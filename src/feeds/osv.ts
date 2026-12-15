// OSV adapter: one feed per ecosystem (osv:<ecosystem>).
// Full path: conditional GET of <eco>/all.zip, two-phase import (hash scan, then write of changed records).
// Incremental path: top of <eco>/modified_id.csv (Range request) and single <ID>.json files when few changed.
// The root all.zip is never used: it contains ecosystems whose licence forbids our use (Chainguard, Wolfi).

import { logEvent, tx } from "../core/db.ts";
import { ECOSYSTEMS, type EcosystemInfo } from "../core/ecosystems.ts";
import {
  type AdapterResult,
  type Downloaded,
  type FeedAdapter,
  type FeedDef,
  type FeedRun,
  FeedError,
  SHRINK,
  TouchSet,
  cacheTampered,
  checkAbort,
  checkShrink,
  downloadToCache,
  fileStamp,
  openVerified,
  sha256Hex,
  unchangedResult,
  yieldNow,
} from "./adapter.ts";
import { parseOsv, type ParsedOsv } from "./osv-parse.ts";
import { AdvisoryStore, isActiveParsed } from "./osv-store.ts";
import { OSV_BASE } from "./sources.ts";
import { ZIP_FEED_LIMITS, ZipReader, type ZipEntry } from "./zip.ts";

/** Incremental path is used when at most this many records changed. */
export const INCREMENTAL_MAX = 200;
/** Full dump at least this often, to notice records removed from the dump. */
export const FULL_EVERY_MS = 7 * 86_400_000;
/** Up to this many changed records are written in one transaction; above it (first import) in batches. */
export const SINGLE_TX_MAX = 500;
const BATCH = 250;
/** Bytes of modified_id.csv read from its top (newest first). ~5 000 lines. */
const CSV_WINDOW = 256 * 1024;
/** Safety margin between the dump time and the cursor, so nothing slips between dump and CSV. */
const CURSOR_MARGIN_MS = 2 * 3_600_000;
const SAFE_NAME = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$/;

interface OsvCursor {
  /** Newest modified_id.csv time (ms) already covered. */
  covered: number;
  fullAt: number;
}

export function osvDirUrl(e: EcosystemInfo): string {
  return `${OSV_BASE}/${encodeURIComponent(e.osvName)}`;
}

export function osvFeedDefs(): FeedDef[] {
  return ECOSYSTEMS.map((e) => ({
    id: `osv:${e.id}`,
    sourceId: "osv",
    label: e.id,
    url: `${osvDirUrl(e)}/all.zip`,
    intervalMinutes: 180,
    defaultEnabled: e.defaultOn,
    auto: e.auto,
    adapter: new OsvAdapter(e),
  }));
}

export class OsvAdapter implements FeedAdapter {
  constructor(private eco: EcosystemInfo) {}

  async run(r: FeedRun): Promise<AdapterResult> {
    const cur = asCursor(r.cursor);
    const store = new AdvisoryStore(r.db);
    const due = r.force || !cur || r.now - cur.fullAt > FULL_EVERY_MS || r.state.records === 0;
    if (!due) {
      const inc = await this.incremental(r, store, cur!);
      if (inc) return inc;
    }
    return this.full(r, store);
  }

  // ------------------------------------------------------------------ incremental

  /** Returns null when the full path is needed. */
  private async incremental(r: FeedRun, store: AdvisoryStore, cur: OsvCursor): Promise<AdapterResult | null> {
    const top = await this.readModified(r, CSV_WINDOW);
    if (!top) return null;
    const ids = new Set<string>();
    let reachedOld = false;
    for (const l of top.lines) {
      if (l.t < cur.covered) {
        reachedOld = true;
        break;
      }
      ids.add(l.id);
    }
    if (!reachedOld && !top.complete) return null; // window too small: many changes
    if (ids.size > INCREMENTAL_MAX) return null;
    const newest = top.lines[0]?.t ?? cur.covered;
    if (ids.size === 0) return unchangedResult(store.count(r.def.id), top.bytes, { cursor: { covered: Math.max(cur.covered, newest), fullAt: cur.fullAt } });

    const dir = osvDirUrl(this.eco);
    const fetched: Array<{ p: ParsedOsv; sha: string }> = [];
    // The increment is a data package too: its hash covers the CSV window and every record, in order.
    const pkg = new Bun.CryptoHasher("sha256").update(top.raw);
    let bytes = top.bytes;
    let n = 0;
    let invalid = 0;
    for (const id of ids) {
      checkAbort(r.signal);
      if (!SAFE_NAME.test(id)) continue;
      const res = await r.outbound.fetch(`${dir}/${encodeURIComponent(id)}.json`, { sourceId: r.def.sourceId, signal: r.signal, maxBytes: 16_000_000 });
      r.progress("download", ++n, ids.size);
      if (res.status === 404) continue; // removed meanwhile; the weekly full run cleans up
      if (res.status !== 200) throw new FeedError("feed.http_status", { status: res.status });
      const raw = new Uint8Array(await res.arrayBuffer());
      bytes += raw.byteLength;
      pkg.update(raw);
      const p = parse(raw);
      if (!p) invalid++;
      else fetched.push({ p, sha: sha256Hex(raw) });
    }

    // Guard (U-24): an increment never removes records, but it can withdraw or empty them. Last copy of an id wins.
    const finalState = new Map<string, boolean>();
    for (const f of fetched) if (store.hash(f.p.advisory.id) !== f.sha) finalState.set(f.p.advisory.id, isActiveParsed(f.p));
    const before = store.activeCount(r.def.id);
    const gone: string[] = [];
    let gained = 0;
    for (const [id, active] of finalState) {
      const was = store.isActiveIn(r.def.id, id);
      if (was && !active) gone.push(id);
      else if (!was && active) gained++;
    }
    const lost = gone.length;
    const after = before - lost + gained;
    checkShrink(r, { before, after, lost, inactive: lost });

    const touched = new TouchSet();
    let added = 0;
    let changed = 0;
    tx(r.db, () => {
      for (const f of fetched) {
        const p = f.p;
        const old = store.hash(p.advisory.id);
        if (old === f.sha) {
          store.link(r.def.id, p.advisory.id);
          continue;
        }
        const kind = store.upsert(r.def.id, p, f.sha);
        if (kind === "added") added++;
        else changed++;
        touched.add(p.advisory.id);
      }
    });
    if (lost > 0) logGone(r, gone, lost, lost);
    const records = store.count(r.def.id);
    const updated = added + changed > 0;
    return {
      outcome: updated ? "updated" : "unchanged",
      records,
      added,
      changed,
      removed: 0,
      bytes,
      touched: touched.list(),
      invalid,
      ...(updated ? { sha256: pkg.digest("hex") } : {}),
      active: after,
      lost,
      cursor: { covered: Math.max(cur.covered, newest), fullAt: cur.fullAt },
    };
  }

  /** Reads the newest lines of <eco>/modified_id.csv. Null when the file is missing. */
  private async readModified(r: FeedRun, window: number): Promise<{ lines: Array<{ t: number; id: string }>; complete: boolean; bytes: number; raw: Uint8Array } | null> {
    const res = await r.outbound.fetch(`${osvDirUrl(this.eco)}/modified_id.csv`, { sourceId: r.def.sourceId, signal: r.signal, headers: { range: `bytes=0-${window - 1}` }, maxBytes: window + 65536 });
    if (res.status === 404 || res.status === 416) return null;
    if (res.status !== 200 && res.status !== 206) throw new FeedError("feed.http_status", { status: res.status });
    const bodyBytes = new Uint8Array(await res.arrayBuffer());
    const text = new TextDecoder().decode(bodyBytes);
    const total = Number(/\/(\d+)$/.exec(res.headers.get("content-range") ?? "")?.[1] ?? NaN);
    const complete = res.status === 200 || (Number.isFinite(total) && total <= window);
    const raw = text.split("\n");
    if (!complete) raw.pop(); // the last line may be cut by the range
    const lines: Array<{ t: number; id: string }> = [];
    for (const line of raw) {
      const i = line.indexOf(",");
      if (i < 0) continue;
      const t = Date.parse(line.slice(0, i));
      let id = line.slice(i + 1).trim();
      const slash = id.lastIndexOf("/");
      if (slash >= 0) id = id.slice(slash + 1);
      if (!Number.isFinite(t) || !id) continue;
      lines.push({ t, id });
    }
    return { lines, complete, bytes: bodyBytes.byteLength, raw: bodyBytes };
  }

  // ------------------------------------------------------------------ full dump

  private async full(r: FeedRun, store: AdvisoryStore): Promise<AdapterResult> {
    // Read the CSV head first: everything up to that time is in a dump published after it.
    const head = await this.readModified(r, 4096).catch(() => null);
    const csvNewest = head?.lines[0]?.t ?? null;
    const dl = await downloadToCache(r, r.def.url, `${fileSafe(r.def.id)}.zip`, "both");
    const cursorAfter = (dumpTime: number | null): OsvCursor => {
      const candidates = [csvNewest, dumpTime !== null ? dumpTime - CURSOR_MARGIN_MS : null].filter((x): x is number => x !== null);
      return { covered: candidates.length ? Math.min(...candidates) : r.now - CURSOR_MARGIN_MS, fullAt: r.now };
    };
    const dumpTime = dl.lastModified ? Date.parse(dl.lastModified) : null;
    if (dl.notModified || dl.sameHash) {
      // sha256 and bytes stay those of the last package actually imported (they are shown as a pair).
      return unchangedResult(store.count(r.def.id), dl.bytes, { etag: dl.etag, lastModified: dl.lastModified, cursor: cursorAfter(Number.isFinite(dumpTime) ? dumpTime : null) });
    }
    const res = await importOsvZip(r, store, dl);
    return { ...res, bytes: dl.bytes, etag: dl.etag, lastModified: dl.lastModified, sha256: dl.sha256, cursor: cursorAfter(Number.isFinite(dumpTime) ? dumpTime : null) };
  }
}

/**
 * Imports one OSV dump file into the database for feed r.def.id.
 * Phase 1 (async, yields): reads every entry, hashes it, compares with the stored hash. Nothing written.
 * Phase 2: writes changed records. Up to SINGLE_TX_MAX changes: one transaction together with links and
 * removals (atomic). Above it (first import of a big ecosystem): batches of BATCH records, each atomic per
 * record, with removals and the feed state written only after all batches succeeded.
 */
export async function importOsvZip(r: FeedRun, store: AdvisoryStore, dl: Downloaded): Promise<Omit<AdapterResult, "bytes">> {
  // The archive sat in the cache between download and now: hash it through the descriptor we then read from.
  const zip = await ZipReader.fromFd(await openVerified(r, dl), { limits: ZIP_FEED_LIMITS.osv, signal: r.signal });
  try {
    const stamp = fileStamp(zip.descriptor);
    const unchangedFile = () => {
      if (fileStamp(zip.descriptor) !== stamp) throw cacheTampered(r, dl.file, dl.sha256, "changed-during-import");
    };
    const jsonEntries: ZipEntry[] = await zip.collect((e) => !e.isDirectory && e.flat && e.name.endsWith(".json"), { signal: r.signal });

    // ---- phase 1: hashes; with a baseline also the id and state of every changed record (guard, U-24)
    const linked = store.feedIds(r.def.id);
    const baseline = store.activeIds(r.def.id);
    // First import has nothing to lose; skipping the extra parse keeps it as fast as before.
    const guard = baseline.size > 0 || r.window.peak > 0;
    const seen = new Set<string>();
    const changed: Array<{ e: ZipEntry; sha: string }> = [];
    const linkOnly: string[] = [];
    const keptActive = new Set<string>(); // unchanged entries that stay active
    const written = new Map<string, boolean>(); // parsed id -> active after the write (last copy wins)
    let invalid = 0;
    let lastYield = Date.now();
    for (let i = 0; i < jsonEntries.length; i++) {
      const e = jsonEntries[i]!;
      let buf: Buffer;
      try {
        buf = zip.read(e);
      } catch {
        invalid++;
        continue;
      }
      const id = e.name.slice(0, -5);
      const sha = sha256Hex(buf);
      const old = store.hash(id);
      if (old === sha) {
        // Same bytes as the stored record of that id, so the content's id is this id.
        seen.add(id);
        const isLinked = linked.has(id);
        if (!isLinked) linkOnly.push(id);
        if (guard && (baseline.has(id) || (!isLinked && store.isActive(id)))) keptActive.add(id);
      } else if (guard) {
        const p = parse(buf);
        if (!p) {
          // A broken update keeps the old record of that name.
          invalid++;
          seen.add(id);
          if (baseline.has(id)) keptActive.add(id);
        } else {
          written.set(p.advisory.id, isActiveParsed(p));
          changed.push({ e, sha });
        }
      } else {
        changed.push({ e, sha });
      }
      if (Date.now() - lastYield > 50) {
        r.progress("parse", i + 1, jsonEntries.length);
        checkAbort(r.signal);
        await yieldNow();
        lastYield = Date.now();
      }
    }
    if (jsonEntries.length > 0 && invalid / jsonEntries.length > 0.3) throw new FeedError("feed.invalid_records", { invalid, total: jsonEntries.length });

    // ---- guard: before anything is written (batch mode commits early)
    let after = 0;
    let lost = 0;
    let inactive = 0;
    const gone: string[] = [];
    if (guard) {
      for (const id of keptActive) if (!written.has(id)) after++;
      for (const a of written.values()) if (a) after++;
      for (const id of baseline) {
        const w = written.get(id);
        if (w === true || (w === undefined && keptActive.has(id))) continue;
        lost++;
        if (w === false) inactive++;
        if (gone.length < GONE_SAMPLE) gone.push(id);
      }
      checkShrink(r, { before: baseline.size, after, lost, inactive });
    }
    unchangedFile();

    // ---- phase 2
    const touched = new TouchSet();
    let added = 0;
    let changedCount = 0;
    let removed = 0;
    const writeOne = (c: { e: ZipEntry; sha: string }) => {
      let p: ParsedOsv | null = null;
      try {
        p = parse(zip.read(c.e));
      } catch {
        p = null;
      }
      if (!p) {
        invalid++;
        seen.add(c.e.name.slice(0, -5)); // keep the old record of that name
        return;
      }
      seen.add(p.advisory.id);
      const kind = store.upsert(r.def.id, p, c.sha);
      if (kind === "added") added++;
      else changedCount++;
      touched.add(p.advisory.id);
    };
    const finish = () => {
      // Too many broken records: refuse before removals (single-transaction mode rolls everything back).
      if (jsonEntries.length > 0 && invalid / jsonEntries.length > 0.3) throw new FeedError("feed.invalid_records", { invalid, total: jsonEntries.length });
      for (const id of linkOnly) store.link(r.def.id, id);
      for (const id of linked) {
        if (seen.has(id)) continue;
        if (store.unlink(r.def.id, id)) removed++;
        touched.add(id);
      }
    };
    if (changed.length <= SINGLE_TX_MAX) {
      tx(r.db, () => {
        changed.forEach(writeOne);
        finish();
      });
      r.progress("store", changed.length, changed.length);
    } else {
      for (let i = 0; i < changed.length; i += BATCH) {
        checkAbort(r.signal);
        tx(r.db, () => changed.slice(i, i + BATCH).forEach(writeOne));
        r.progress("store", Math.min(i + BATCH, changed.length), changed.length);
        await yieldNow();
      }
      unchangedFile(); // removals last, and only from the file that was verified
      tx(r.db, finish);
    }
    if (lost > 0) logGone(r, gone, lost, inactive);
    return {
      outcome: added + changedCount + removed > 0 || linkOnly.length > 0 ? "updated" : "unchanged",
      records: store.count(r.def.id),
      added,
      changed: changedCount,
      removed,
      touched: touched.list(),
      invalid,
      active: guard ? after : store.activeCount(r.def.id),
      lost,
    };
  } finally {
    zip.close();
  }
}

/** At most this many ids of vanished or withdrawn records go into one audit event. */
const GONE_SAMPLE = 50;

/**
 * Audit trail for records that stopped counting (removed from the dump or withdrawn). The engine closes the
 * findings of such advisories on the next re-match; this event lets a person see why.
 */
function logGone(r: FeedRun, sample: string[], lost: number, withdrawn: number): void {
  logEvent(r.db, "feed", "feed.records_gone", { feedId: r.def.id, lost, withdrawn, ids: sample.slice(0, GONE_SAMPLE) }, { level: lost >= SHRINK.minLoss ? "warn" : "info" });
}

function parse(raw: Uint8Array): ParsedOsv | null {
  try {
    return parseOsv(JSON.parse(new TextDecoder().decode(raw)));
  } catch {
    return null;
  }
}

function asCursor(c: unknown): OsvCursor | null {
  if (typeof c !== "object" || c === null) return null;
  const o = c as Record<string, unknown>;
  if (typeof o.covered !== "number" || typeof o.fullAt !== "number") return null;
  return { covered: o.covered, fullAt: o.fullAt };
}

export function fileSafe(id: string): string {
  return id.toLowerCase().replace(/[^a-z0-9._-]+/g, "_");
}
