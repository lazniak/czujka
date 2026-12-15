// CVE List V5 adapter (optional, off by default): the release files of github.com/CVEProject/cvelistV5.
//
// Every hourly release (tag cve_<YYYY-MM-DD>_<HH>00Z) carries the whole list at midnight UTC of that day
// (<day>_all_CVEs_at_midnight.zip.zip, about 700 MB, a zip inside a zip) and a delta with every record added or
// changed since that midnight (<day>_delta_CVEs_at_<HH>00Z.zip, kilobytes to a few megabytes). One request to the
// GitHub API (releases/latest, conditional with the stored ETag; 60 requests an hour are allowed without a token)
// names the newest release; the files themselves come from github.com release downloads (redirected to GitHub's
// asset host). The request list is the same on every machine: nothing depends on the user's projects.
//
// Updates: the first run, a gap of more than one day, a forced run and every 7 days import the midnight baseline in
// full (the only runs that remove records, after the shrink guard). Otherwise a run applies the newest delta; when
// the day changed since the last run it first applies the 23:00Z delta of the previous day, so only changes made in
// the last hour before midnight wait for the next baseline (at most 7 days).
//
// Integrity: the SHA-256 digest GitHub publishes for each asset is compared with the downloaded bytes (when the
// API gives one), the size with the asset size, every zip entry is checked against its CRC-32 and size, the inner
// archive is extracted by streaming with a size cap, and the cache copy is hashed through the descriptor it is read
// from. Records are parsed one at a time and written in short transactions.

import { join } from "node:path";
import { type AdapterResult, type FeedAdapter, type FeedDef, type FeedRun, FeedError, TouchSet, cacheTampered, checkAbort, checkShrink, fileStamp, openVerified, yieldNow } from "./adapter.ts";
import { advisoriesNeedingCveData, CVE_RE, type CveRecord, CveWriter, cveCount, cveIdsOf, downloadGuarded, pushCwe, removeCacheFile, score, summaryOf, timeOf, vector } from "./cve-store.ts";
import { type ZipEntry, ZipError, ZIP_FEED_LIMITS, ZipReader } from "./zip.ts";

export const CVELIST_API = "https://api.github.com/repos/CVEProject/cvelistV5/releases";
export const CVELIST_DOWNLOAD = "https://github.com/CVEProject/cvelistV5/releases/download";
export const CVELIST_LIMITS = {
  baselineEveryMs: 7 * 86_400_000,
  maxBaselineBytes: 1_400_000_000,
  maxInnerBytes: 4_000_000_000,
  maxDeltaBytes: 512_000_000,
  maxRecordBytes: 4_000_000,
  maxRecords: 2_000_000,
  maxInvalidRatio: 0.3,
} as const;

const TAG_RE = /^cve_(\d{4}-\d{2}-\d{2})_(\d{2})00Z$/;
const BASELINE_RE = /^\d{4}-\d{2}-\d{2}_all_CVEs_at_midnight\.zip(\.zip)?$/;
const DELTA_RE = /^\d{4}-\d{2}-\d{2}_delta_CVEs_at_\d{4}Z\.zip$/;
const RECORD_RE = /(?:^|\/)(CVE-\d{4}-\d{4,9})\.json$/;

export function cvelistFeedDef(): FeedDef {
  return { id: "cvelist", sourceId: "cve", label: "CVE List V5 (CVE Program)", url: "https://github.com/CVEProject/cvelistV5/releases", intervalMinutes: 360, defaultEnabled: false, auto: false, adapter: new CvelistAdapter() };
}

export interface ReleaseAsset {
  name: string;
  url: string;
  size: number;
  sha256: string | null;
}

export interface CvelistRelease {
  tag: string;
  day: string;
  hour: number;
  baseline: ReleaseAsset | null;
  delta: ReleaseAsset | null;
}

/** GitHub release JSON to the two assets Czujka uses. Download URLs are built from tag and name, never taken. */
export function parseRelease(json: unknown): CvelistRelease {
  const o = json as Record<string, unknown> | null;
  const tag = typeof o?.tag_name === "string" ? o.tag_name : "";
  const m = TAG_RE.exec(tag);
  if (!m || !Array.isArray(o?.assets)) throw new FeedError("feed.bad_format", { reason: "release" });
  let baseline: ReleaseAsset | null = null;
  let delta: ReleaseAsset | null = null;
  for (const a of o.assets as unknown[]) {
    const x = a as Record<string, unknown>;
    const name = typeof x?.name === "string" ? x.name : "";
    const size = typeof x?.size === "number" && Number.isSafeInteger(x.size) && x.size > 0 ? x.size : 0;
    if (!size) continue;
    const dg = typeof x.digest === "string" ? /^sha256:([0-9a-fA-F]{64})$/.exec(x.digest) : null;
    const asset = { name, url: `${CVELIST_DOWNLOAD}/${tag}/${encodeURIComponent(name)}`, size, sha256: dg ? dg[1]!.toLowerCase() : null };
    if (BASELINE_RE.test(name)) baseline = asset;
    else if (DELTA_RE.test(name)) delta = asset;
  }
  return { tag, day: m[1]!, hour: Number(m[2]), baseline, delta };
}

/** One CVE JSON 5.x record to the stored fields; null when unusable. */
export function parseCveRecord(json: unknown): CveRecord | null {
  const o = json as Record<string, unknown> | null;
  const meta = o?.cveMetadata as Record<string, unknown> | undefined;
  if (typeof meta !== "object" || meta === null) return null;
  const id = typeof meta.cveId === "string" ? meta.cveId.trim().toUpperCase() : "";
  if (!CVE_RE.test(id)) return null;
  const state = meta.state === "PUBLISHED" || meta.state === "REJECTED" ? meta.state : null;
  if (!state) return null;
  const containers = (o?.containers ?? {}) as Record<string, unknown>;
  const cna = (typeof containers.cna === "object" && containers.cna !== null ? containers.cna : {}) as Record<string, unknown>;
  const adp = Array.isArray(containers.adp) ? (containers.adp as unknown[]).filter((x): x is Record<string, unknown> => typeof x === "object" && x !== null) : [];
  let v3: { s: number | null; v: string | null } | null = null;
  let v4: { s: number | null; v: string | null } | null = null;
  const cwe: string[] = [];
  // the CNA (the record's author) first, then the ADP containers (CISA-ADP adds scores and CWE to many records)
  for (const c of [cna, ...adp]) {
    for (const m of Array.isArray(c.metrics) ? (c.metrics as unknown[]) : []) {
      const x = m as Record<string, unknown>;
      const m3 = (x?.cvssV3_1 ?? x?.cvssV3_0) as Record<string, unknown> | undefined;
      if (!v3 && m3 && score(m3.baseScore) !== null) v3 = { s: score(m3.baseScore), v: vector(m3.vectorString, /^CVSS:3\.[01]\//) };
      const m4 = x?.cvssV4_0 as Record<string, unknown> | undefined;
      if (!v4 && m4 && score(m4.baseScore) !== null) v4 = { s: score(m4.baseScore), v: vector(m4.vectorString, /^CVSS:4\.0\//) };
    }
    for (const p of Array.isArray(c.problemTypes) ? (c.problemTypes as unknown[]) : []) {
      for (const d of Array.isArray((p as { descriptions?: unknown })?.descriptions) ? (p as { descriptions: unknown[] }).descriptions : []) pushCwe(cwe, (d as { cweId?: unknown })?.cweId);
    }
  }
  const texts = state === "REJECTED" ? cna.rejectedReasons : cna.descriptions;
  let summary: string | null = null;
  if (Array.isArray(texts)) {
    const en = texts.find((d) => typeof d === "object" && d !== null && String((d as { lang?: unknown }).lang ?? "").toLowerCase().startsWith("en"));
    summary = summaryOf((en as { value?: unknown } | undefined)?.value);
  }
  return {
    cveId: id,
    state,
    published: timeOf(meta.datePublished),
    modified: timeOf(meta.dateUpdated),
    cvss3Score: v3?.s ?? null,
    cvss3Vector: v3?.v ?? null,
    cvss4Score: v4?.s ?? null,
    cvss4Vector: v4?.v ?? null,
    cwe,
    summary,
    cpes: [],
  };
}

interface Cursor {
  tag: string;
  day: string;
  baselineDay: string;
  baselineAt: number;
}

function readCursor(c: unknown): Cursor | null {
  const o = c as Record<string, unknown> | null;
  if (!o || typeof o.tag !== "string" || typeof o.day !== "string" || typeof o.baselineDay !== "string" || typeof o.baselineAt !== "number") return null;
  return { tag: o.tag, day: o.day, baselineDay: o.baselineDay, baselineAt: o.baselineAt };
}

const dayMs = (d: string) => Date.parse(`${d}T00:00:00Z`);

class CvelistAdapter implements FeedAdapter {
  async run(r: FeedRun): Promise<AdapterResult> {
    const cur = readCursor(r.cursor);
    const before = cveCount(r.db, "cvelist");
    const headers: Record<string, string> = { accept: "application/vnd.github+json" };
    if (!r.force && cur && r.state.etag) headers["if-none-match"] = r.state.etag;
    const res = await r.outbound.fetch(`${CVELIST_API}/latest`, { sourceId: r.def.sourceId, signal: r.signal, maxBytes: 2_000_000, headers });
    if (res.status === 304) return { outcome: "unchanged", records: before, added: 0, changed: 0, removed: 0, bytes: 0, touched: [] };
    if (res.status !== 200) throw new FeedError("feed.http_status", { status: res.status, file: "releases/latest" });
    const etag = res.headers.get("etag");
    const latest = parseRelease(await jsonOf(res));
    if (!r.force && cur && latest.tag === cur.tag) return { outcome: "unchanged", records: before, added: 0, changed: 0, removed: 0, bytes: 0, touched: [], etag };

    const writer = new CveWriter(r.db, "cvelist", false);
    let bytes = 0;
    let invalid = 0;
    let lost = 0;
    const gapDays = cur ? (dayMs(latest.day) - dayMs(cur.day)) / 86_400_000 : Infinity;
    let rebaseline = r.force || !cur || gapDays > 1 || gapDays < 0 || r.now - cur.baselineAt >= CVELIST_LIMITS.baselineEveryMs;
    if (!rebaseline && cur && latest.day !== cur.day) {
      // the previous day's last delta closes most of the gap up to midnight
      const prevTag = `cve_${cur.day}_2300Z`;
      const p = await r.outbound.fetch(`${CVELIST_API}/tags/${prevTag}`, { sourceId: r.def.sourceId, signal: r.signal, maxBytes: 2_000_000, headers: { accept: "application/vnd.github+json" } });
      if (p.status === 200) {
        const prev = parseRelease(await jsonOf(p));
        if (prev.tag !== cur.tag && prev.delta) {
          const d = await this.importArchive(r, prev.delta, "cvelist-delta-prev.zip", CVELIST_LIMITS.maxDeltaBytes, writer, null);
          bytes += d.bytes;
          invalid += d.invalid;
        }
      } else rebaseline = true;
    }
    let baselineDay = cur?.baselineDay ?? latest.day;
    let baselineAt = cur?.baselineAt ?? r.now;
    if (rebaseline) {
      if (!latest.baseline) throw new FeedError("feed.bad_format", { reason: "release without baseline", tag: latest.tag });
      const seen = new Set<string>();
      const b = await this.importArchive(r, latest.baseline, "cvelist-baseline.zip", CVELIST_LIMITS.maxBaselineBytes, writer, seen);
      bytes += b.bytes;
      invalid += b.invalid;
      const gone: string[] = [];
      for (const id of await cveIdsOf(r.db, "cvelist", r.signal)) if (!seen.has(id)) gone.push(id);
      lost = gone.length;
      checkShrink(r, { before, after: before + writer.added - lost, lost });
      await writer.remove(gone, r.signal);
      baselineDay = latest.day;
      baselineAt = r.now;
    }
    if (latest.delta) {
      const d = await this.importArchive(r, latest.delta, "cvelist-delta.zip", CVELIST_LIMITS.maxDeltaBytes, writer, null);
      bytes += d.bytes;
      invalid += d.invalid;
    }
    const touched = new TouchSet();
    await advisoriesNeedingCveData(r.db, writer.touchedCves, touched, r.signal);
    const records = cveCount(r.db, "cvelist");
    return {
      outcome: writer.added + writer.changed + writer.removed > 0 ? "updated" : "unchanged",
      records,
      added: writer.added,
      changed: writer.changed,
      removed: writer.removed,
      bytes,
      touched: touched.list(),
      touchedTruncated: touched.overflow,
      invalid,
      etag,
      cursor: { tag: latest.tag, day: latest.day, baselineDay, baselineAt } satisfies Cursor,
      active: records,
      lost,
    };
  }

  /**
   * Downloads one release asset, checks it, and imports every CVE record in it (also inside one nested archive).
   * `seen` collects the ids (full baseline only). The cache copies are removed afterwards.
   */
  private async importArchive(r: FeedRun, asset: ReleaseAsset, fileName: string, maxBytes: number, writer: CveWriter, seen: Set<string> | null): Promise<{ bytes: number; invalid: number }> {
    if (asset.size > maxBytes) throw new FeedError("feed.too_large", { file: asset.name, size: asset.size, max: maxBytes });
    const innerName = fileName.replace(/\.zip$/, "") + "-inner.zip";
    const inner = join(r.cacheDir, innerName);
    r.hold(inner);
    // the cache guard (U-11) checks the folder before the request and every write; openVerified each read
    const dl = await downloadGuarded(r, asset.url, fileName, maxBytes);
    const file = dl.file;
    if (dl.status !== 200) {
      removeCacheFile(r, file);
      throw new FeedError("feed.http_status", { status: dl.status, file: asset.name });
    }
    if (dl.bytes !== asset.size || (asset.sha256 && asset.sha256 !== dl.sha256)) {
      removeCacheFile(r, file);
      throw new FeedError("feed.hash_mismatch", { file: asset.name });
    }
    let outer: ZipReader | null = null;
    let zip: ZipReader | null = null;
    let innerFd = -1;
    try {
      outer = await ZipReader.fromFd(await openVerified(r, dl), { limits: ZIP_FEED_LIMITS.cvelist, signal: r.signal });
      const entries = await outer.collect((e) => !e.isDirectory, { signal: r.signal });
      const nested = entries.length === 1 && entries[0]!.name.toLowerCase().endsWith(".zip") ? entries[0]! : null;
      if (nested) {
        // our own write into the checked folder, like a download: checked before, recorded after, read verified
        removeCacheFile(r, inner);
        await r.cacheGuard?.check("download");
        let out: { bytes: number; sha256: string };
        try {
          out = await outer.extractTo(nested, inner, { maxBytes: CVELIST_LIMITS.maxInnerBytes, signal: r.signal, onProgress: (done, total) => r.progress("parse", done, total) });
        } catch (e) {
          checkAbort(r.signal);
          throw e;
        }
        if (r.cacheGuard) {
          r.cacheGuard.wrote();
          r.cacheGuard.checkSync("downloaded");
        }
        outer.close();
        outer = null;
        zip = await ZipReader.fromFd(await openVerified(r, { notModified: false, sameHash: false, file: inner, bytes: out.bytes, sha256: out.sha256, etag: null, lastModified: null }), { limits: ZIP_FEED_LIMITS.cvelist, signal: r.signal });
        innerFd = zip.descriptor;
      } else {
        zip = outer;
        outer = null;
      }
      // V-18: the archive read is the one hashed: a write in place during the import stops it (size or time)
      const z = zip;
      const stamp = fileStamp(z.descriptor);
      const unchanged = () => {
        if (fileStamp(z.descriptor) !== stamp) throw cacheTampered(r, z.descriptor === innerFd ? inner : file, dl.sha256, "changed-during-import");
      };
      return { bytes: dl.bytes, invalid: await this.readRecords(r, zip, writer, seen, asset.name, unchanged) };
    } catch (e) {
      if (e instanceof ZipError && e.code === "zip.aborted") throw new FeedError("feed.aborted");
      if (e instanceof ZipError) throw new FeedError("feed.bad_format", { file: asset.name, reason: e.code });
      throw e;
    } finally {
      outer?.close();
      zip?.close();
      removeCacheFile(r, inner);
      removeCacheFile(r, file); // imported: the next run decides by the release tag, not by this copy
    }
  }

  /**
   * Two passes over the archive. Pass 1 parses every record and stores nothing; when the share of invalid records is
   * over the limit the archive fails there, before any row is written. Pass 2 parses again and writes. Memory stays
   * bounded: one record at a time, no list of parsed records is kept.
   */
  private async readRecords(r: FeedRun, zip: ZipReader, writer: CveWriter, seen: Set<string> | null, file: string, unchanged: () => void = () => {}): Promise<number> {
    const list: ZipEntry[] = await zip.collect((e) => !e.isDirectory && RECORD_RE.test(e.name), { signal: r.signal });
    if (list.length > CVELIST_LIMITS.maxRecords) throw new FeedError("feed.too_many_records", { file, records: list.length, max: CVELIST_LIMITS.maxRecords });
    const checked = await this.passOver(r, zip, list, null, null, file, unchanged);
    unchanged();
    return this.passOver(r, zip, list, writer, seen, file, unchanged, checked);
  }

  /** One pass over the records; writer null only counts. Returns the number of invalid records. */
  private async passOver(r: FeedRun, zip: ZipReader, list: ZipEntry[], writer: CveWriter | null, seen: Set<string> | null, file: string, unchanged: () => void, expectInvalid?: number): Promise<number> {
    let invalid = 0;
    let last = Date.now();
    r.progress(writer ? "store" : "parse", 0, list.length);
    for (let i = 0; i < list.length; i++) {
      const e = list[i]!;
      let rec: CveRecord | null = null;
      try {
        rec = parseCveRecord(JSON.parse(zip.read(e, CVELIST_LIMITS.maxRecordBytes).toString("utf8")));
      } catch {
        rec = null;
      }
      // the file name and the id inside must agree (a record filed under another id is not trusted)
      if (!rec || rec.cveId !== RECORD_RE.exec(e.name)![1]) {
        invalid++;
      } else if (writer) {
        seen?.add(rec.cveId);
        if (writer.add(rec)) {
          unchanged();
          writer.flush();
        }
      }
      if (Date.now() - last > 20) {
        unchanged();
        writer?.flush();
        r.progress(writer ? "store" : "parse", i + 1, list.length);
        checkAbort(r.signal);
        await yieldNow();
        last = Date.now();
      }
    }
    unchanged();
    writer?.flush();
    r.progress(writer ? "store" : "parse", list.length, list.length);
    if (list.length > 0 && invalid / list.length > CVELIST_LIMITS.maxInvalidRatio) throw new FeedError("feed.invalid_records", { file, invalid, total: list.length });
    // the archive must read the same the second time (a write in place between the passes is caught by unchanged())
    if (expectInvalid !== undefined && invalid !== expectInvalid) throw new FeedError("feed.bad_format", { file, reason: "changed_between_passes" });
    return invalid;
  }
}

async function jsonOf(res: Response): Promise<unknown> {
  try {
    return JSON.parse(await res.text());
  } catch {
    throw new FeedError("feed.bad_format", { reason: "json" });
  }
}

