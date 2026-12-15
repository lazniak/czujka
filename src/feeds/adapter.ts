// Internal interface shared by all feed adapters, plus small helpers (conditional download, limits).

import { closeSync, existsSync, fstatSync, mkdirSync, openSync, readFileSync, readSync, unlinkSync, utimesSync } from "node:fs";
import { basename, join } from "node:path";
import { LIMITS } from "../core/config.ts";
import type { Core, Outbound } from "../core/contracts.ts";
import { type Db, logEvent } from "../core/db.ts";
import { CzujkaError } from "../core/types.ts";
import type { CacheCheck } from "./cache-guard.ts";

/** Error with a stable code. The runner stores it in feed_state and in the result. */
export class FeedError extends Error {
  constructor(
    public readonly code: string,
    public readonly detail: Record<string, unknown> = {},
  ) {
    super(code);
    this.name = "FeedError";
  }
}

export interface FeedStateRow {
  feed_id: string;
  source_id: string;
  label: string;
  url: string;
  enabled: number;
  enabled_by: string | null;
  status: string;
  etag: string | null;
  last_modified: string | null;
  sha256: string | null;
  bytes: number | null;
  records: number;
  last_attempt_at: number | null;
  last_success_at: number | null;
  last_changed_at: number | null;
  next_due_at: number | null;
  interval_minutes: number;
  error_code: string | null;
  error_detail: string | null;
  cursor: string | null;
}

export interface FeedRun {
  core: Core;
  db: Db;
  outbound: Outbound;
  def: FeedDef;
  state: FeedStateRow;
  force: boolean;
  signal?: AbortSignal;
  /** Folder for this module's downloads (exists). */
  cacheDir: string;
  /** Adapter-private cursor from the previous successful run (parsed JSON), or null. */
  cursor: unknown;
  now: number;
  progress(phase: "download" | "parse" | "store", done: number, total: number | null): void;
  /** Protects a cache file from cleanup while the run uses it. */
  hold(file: string): void;
  /**
   * A person accepted, for this one run, a drop that the mass-disappearance guard would refuse. Set only by a
   * human command (CLI, panel); the scheduler and updateAll never pass it.
   */
  acceptShrink: boolean;
  /** Who started the run (audit log actor). */
  actor: string;
  /** Last WINDOW_DAYS of successful runs: highest active-record count and active ids lost in total. */
  window: { peak: number; lost: number };
  /** Mutable notes the runner persists after the adapter returns or throws. */
  track: RunTrack;
  /**
   * U-11: checks of a cache folder outside the data folder, right before each download, after it and before a cached
   * file is read (cache-guard.ts). Absent for the cache in the data folder and in tests that build a run by hand.
   */
  cacheGuard?: CacheCheck;
}

export interface RunTrack {
  /** SHA-256 of this feed's file in the cache as written by our own download; null = unknown. */
  fileSha: string | null;
  /** SHA-256 of the last downloaded package that a successful run processed (for "same bytes" skips). */
  goodSha: string | null;
  /** Set when this run downloaded a new package (200). */
  downloaded: string | null;
  /** Guard code a person overrode in this run (acceptShrink); the runner then restarts the 30-day window. */
  accepted: string | null;
}

export interface AdapterResult {
  outcome: "updated" | "unchanged";
  records: number;
  added: number;
  changed: number;
  removed: number;
  /** Bytes transferred in this run. */
  bytes: number;
  touched: string[];
  /**
   * More ids were touched than `touched` holds (TouchSet.overflow). When undefined the runner treats a list that
   * reached TOUCHED_CAP as cut.
   */
  touchedTruncated?: boolean;
  /** Validation failures (skipped records). */
  invalid?: number;
  /** New conditional-request state; undefined keeps the stored value. */
  etag?: string | null;
  lastModified?: string | null;
  sha256?: string | null;
  /** New cursor; undefined keeps the stored one. */
  cursor?: unknown;
  /** Active records after the run (OSV: carried by this feed, not withdrawn, with affected packages). */
  active?: number;
  /** Active records of the previous state that this run removed or made inactive. */
  lost?: number;
}

export interface FeedAdapter {
  run(r: FeedRun): Promise<AdapterResult>;
}

export interface FeedDef {
  id: string;
  sourceId: string;
  label: string;
  url: string;
  intervalMinutes: number;
  defaultEnabled: boolean;
  /** May be switched on by a scan without asking the user. */
  auto: boolean;
  adapter: FeedAdapter;
}

/** Cap for touchedAdvisories (FeedUpdateResult). */
export const TOUCHED_CAP = 5000;

export class TouchSet {
  private set = new Set<string>();
  overflow = false;
  add(id: string): void {
    if (this.set.has(id)) return;
    if (this.set.size >= TOUCHED_CAP) {
      this.overflow = true;
      return;
    }
    this.set.add(id);
  }
  list(): string[] {
    return [...this.set];
  }
}

/**
 * Mass-disappearance guard (U-24, S-17). Counted on the SET of active record ids, never on archive entries:
 * swapping every record for another, 100 copies of one record and mass "withdrawn" all lose active ids.
 */
export const SHRINK = {
  /** One run may lose at most this share of the active ids it started with. */
  dropRatio: LIMITS.maxDropRatio,
  /** Tiny feeds may lose a handful whatever the ratio (3 -> 2 is not an outage). */
  minLoss: 10,
  /**
   * Over the last 30 days (successful runs) the feed may lose at most this share of its highest active count,
   * counted both as a count drop and as the sum of ids lost. Real feeds lose well under 2% a month (withdrawals,
   * merged duplicates; OSV npm ~0.1%), so 30% is a wide margin and stays the same number as the per-run rule.
   * Losing 29% per run in steps (S-17) or swapping 29% of ids per run hits it on the second step.
   */
  windowDays: 30,
  windowRatio: LIMITS.maxDropRatio,
  /**
   * Records that stay in the dump but turn inactive (withdrawn or no affected packages left) in one run.
   * Publishers withdraw a few dozen a month (GHSA) and at most a few hundred false-positive MAL records at once:
   * 5% of the feed (npm: ~10 000), at least 20, is far above that.
   */
  withdrawnRatio: 0.05,
  minWithdrawn: 20,
} as const;

export interface ShrinkStats {
  /** Active ids before the run. */
  before: number;
  /** Active ids after the run. */
  after: number;
  /** Active ids of before that are gone or inactive after the run. */
  lost: number;
  /** Of lost: ids still in the data but withdrawn or emptied. */
  inactive?: number;
}

/**
 * Throws feed.mass_withdrawn, feed.mass_drop or feed.mass_drop_30d when the run would lose too much. With
 * acceptShrink (a person's explicit command) it logs feed.shrink_accepted instead and lets the run through.
 */
export function checkShrink(r: FeedRun, s: ShrinkStats): void {
  const inactive = s.inactive ?? 0;
  const peak = Math.max(r.window.peak, s.before);
  const lost30 = r.window.lost + s.lost;
  const withdrawnLimit = Math.max(SHRINK.minWithdrawn, Math.floor(s.before * SHRINK.withdrawnRatio));
  let code: string | null = null;
  let detail: Record<string, unknown> = {};
  if (inactive > withdrawnLimit) {
    code = "feed.mass_withdrawn";
    detail = { withdrawn: inactive, before: s.before, limit: withdrawnLimit };
  } else if (s.before > 0 && s.lost >= SHRINK.minLoss && s.lost / s.before > SHRINK.dropRatio) {
    code = "feed.mass_drop";
    detail = { previous: s.before, next: s.after, lost: s.lost };
  } else if (peak > 0) {
    const drop = peak - s.after;
    if ((drop >= SHRINK.minLoss && drop / peak > SHRINK.windowRatio) || (lost30 >= SHRINK.minLoss && lost30 / peak > SHRINK.windowRatio)) {
      code = "feed.mass_drop_30d";
      detail = { peak, next: s.after, lost30, days: SHRINK.windowDays };
    }
  }
  if (!code) return;
  if (r.acceptShrink) {
    r.track.accepted = code;
    logEvent(r.db, "security", "feed.shrink_accepted", { feedId: r.def.id, code, ...detail }, { level: "warn", actor: r.actor });
    return;
  }
  throw new FeedError(code, detail);
}

/** before/after/lost of a full replace keyed by id (non-OSV feeds: every row is active). */
export function shrinkOf(oldKeys: Iterable<string>, fresh: Set<string>): ShrinkStats {
  let before = 0;
  let lost = 0;
  for (const k of oldKeys) {
    before++;
    if (!fresh.has(k)) lost++;
  }
  return { before, after: fresh.size, lost };
}

// ---------------------------------------------------------------- cache integrity

const HASH_CHUNK = 1 << 20;

/** SHA-256 of an open file in 1 MiB positional reads, pausing every ~20 ms so the HTTP server keeps answering. */
export async function sha256OfFd(fd: number, signal?: AbortSignal): Promise<string> {
  const h = new Bun.CryptoHasher("sha256");
  const buf = Buffer.allocUnsafe(HASH_CHUNK);
  let pos = 0;
  let last = Date.now();
  for (;;) {
    const n = readSync(fd, buf, 0, HASH_CHUNK, pos);
    if (n <= 0) break;
    h.update(buf.subarray(0, n));
    pos += n;
    if (Date.now() - last > 20) {
      checkAbort(signal);
      await yieldNow();
      last = Date.now();
    }
  }
  return h.digest("hex");
}

export function sha256Hex(b: Uint8Array): string {
  return new Bun.CryptoHasher("sha256").update(b).digest("hex");
}

/**
 * A cache file differs from what our own download wrote: another process changed it. The file is deleted (the
 * next run downloads again), a security event is logged and the run fails with feed.cache_tampered.
 */
export function cacheTampered(r: FeedRun, file: string, expected: string, actual: string): FeedError {
  try {
    unlinkSync(file);
  } catch {
    // locked or gone; the cache cleanup retries
  }
  r.track.fileSha = null;
  logEvent(r.db, "security", "feed.cache_tampered", { feedId: r.def.id, file: basename(file), expected: expected.slice(0, 16), actual: actual.slice(0, 16) }, { level: "error" });
  return new FeedError("feed.cache_tampered", { file: basename(file) });
}

/**
 * Opens a downloaded cache file, checks its hash and returns the still-open descriptor for the reader: a file
 * swapped by name after the check cannot slip in, and nothing (not even the ZIP directory) is parsed before
 * the bytes are known to be the ones our download wrote.
 */
export async function openVerified(r: FeedRun, dl: Downloaded): Promise<number> {
  await r.cacheGuard?.check("import");
  const fd = openSync(dl.file, "r");
  let actual: string;
  try {
    r.cacheGuard?.checkFile(fd, dl.file, "import");
    actual = await sha256OfFd(fd, r.signal);
  } catch (e) {
    closeSync(fd);
    throw e;
  }
  if (actual !== dl.sha256) {
    closeSync(fd); // before the delete: Windows keeps an open file
    throw cacheTampered(r, dl.file, dl.sha256, actual);
  }
  return fd;
}

/** Reads a downloaded cache file whole and checks it against the hash computed while downloading. */
export function readVerified(r: FeedRun, dl: Downloaded): Buffer {
  let buf: Buffer;
  if (r.cacheGuard) {
    // U-11: the folder is the one checked before the download, and the bytes come from the checked descriptor
    r.cacheGuard.checkSync("import");
    const fd = openSync(dl.file, "r");
    try {
      r.cacheGuard.checkFile(fd, dl.file, "import");
      buf = readFileSync(fd);
    } finally {
      closeSync(fd);
    }
  } else {
    buf = readFileSync(dl.file);
  }
  const actual = sha256Hex(buf);
  if (actual !== dl.sha256) throw cacheTampered(r, dl.file, dl.sha256, actual);
  return buf;
}

/** Size and change time of an open file: a cheap tripwire for in-place writes during a long import. */
export function fileStamp(fd: number): string {
  const st = fstatSync(fd);
  return `${st.size}:${st.mtimeMs}`;
}

export type ConditionalMode = "both" | "etag" | "lm" | "none";

export interface Downloaded {
  notModified: boolean;
  /** Same bytes as last time (hash), even though the server sent 200. */
  sameHash: boolean;
  file: string;
  bytes: number;
  sha256: string;
  etag: string | null;
  lastModified: string | null;
}

/** Conditional GET of url into the cache folder. */
export async function downloadToCache(r: FeedRun, url: string, fileName: string, mode: ConditionalMode = "both", maxBytes?: number): Promise<Downloaded> {
  const file = join(r.cacheDir, fileName);
  // U-11: right before anything is requested or written, not up to 10 minutes earlier
  await r.cacheGuard?.check("download");
  mkdirSync(r.cacheDir, { recursive: true });
  const headers: Record<string, string> = {};
  const haveFile = existsSync(file);
  if (!r.force) {
    if ((mode === "both" || mode === "etag") && r.state.etag) headers["if-none-match"] = r.state.etag;
    if ((mode === "both" || mode === "lm") && r.state.last_modified) headers["if-modified-since"] = r.state.last_modified;
  }
  r.hold(file);
  const guard = r.cacheGuard;
  let res: Awaited<ReturnType<Outbound["download"]>>;
  try {
    res = await r.outbound.download(url, file, {
      headers,
      sourceId: r.def.sourceId,
      signal: r.signal,
      maxBytes,
      onProgress: (done, total) => r.progress("download", done, total),
      ...(guard ? { checkFile: (fd: number, p: string) => guard.checkFile(fd, p, "download") } : {}),
    });
  } catch (e) {
    // A folder swapped during the download makes the rename or a write fail: name the cause, not the symptom.
    if (guard && !(e instanceof CzujkaError && e.code === "feed.cache_insecure")) await guard.check("download");
    throw e;
  }
  if (guard && res.status !== 304) {
    guard.wrote();
    guard.checkSync("downloaded");
  }
  if (res.status === 304) {
    // Nothing is imported on 304, but a cache file that no longer matches our own download was changed by
    // someone else: report it and drop the file instead of keeping it around as trusted.
    if (haveFile && r.track.fileSha) await verifyPath(r, file, r.track.fileSha);
    else if (!haveFile) r.track.fileSha = null;
    if (haveFile) touch(file);
    return { notModified: true, sameHash: true, file, bytes: 0, sha256: r.track.fileSha ?? "", etag: res.etag ?? r.state.etag, lastModified: res.lastModified ?? r.state.last_modified };
  }
  r.track.fileSha = res.sha256;
  r.track.downloaded = res.sha256;
  return {
    notModified: false,
    // Compared with the last package a successful run processed, not with a failed (refused) one.
    sameHash: !r.force && !!r.track.goodSha && r.track.goodSha === res.sha256,
    file,
    bytes: res.bytes,
    sha256: res.sha256,
    etag: res.etag,
    lastModified: res.lastModified,
  };
}

async function verifyPath(r: FeedRun, file: string, expected: string): Promise<void> {
  let fd: number;
  try {
    fd = openSync(file, "r");
  } catch {
    r.track.fileSha = null; // cleaned meanwhile: nothing left to trust
    return;
  }
  let actual: string;
  try {
    r.cacheGuard?.checkFile(fd, file, "import");
    actual = await sha256OfFd(fd, r.signal);
  } finally {
    closeSync(fd);
  }
  if (actual !== expected) throw cacheTampered(r, file, expected, actual);
}

/** LRU: a cache hit refreshes the file time. */
export function touch(file: string): void {
  try {
    const t = new Date();
    utimesSync(file, t, t);
  } catch {
    // file may have been cleaned meanwhile
  }
}

export function unchangedResult(records: number, bytes = 0, extra: Partial<AdapterResult> = {}): AdapterResult {
  return { outcome: "unchanged", records, added: 0, changed: 0, removed: 0, bytes, touched: [], ...extra };
}

/** Yields to the event loop so the HTTP server stays responsive during long imports. */
export function yieldNow(): Promise<void> {
  return new Promise((res) => setImmediate(res));
}

export function checkAbort(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw new FeedError("feed.aborted");
}

/** Maps CVE ids to advisory ids that carry them (own id or alias). */
export function advisoriesForCves(db: Db, cves: Iterable<string>, into: TouchSet): void {
  const own = db.query<{ id: string }, [string]>("SELECT id FROM advisory WHERE id = ?");
  const viaAlias = db.query<{ advisory_id: string }, [string]>("SELECT advisory_id FROM alias WHERE alias = ?");
  for (const cve of cves) {
    if (into.overflow) return;
    if (own.get(cve)) into.add(cve);
    for (const row of viaAlias.all(cve)) into.add(row.advisory_id);
  }
}

export function toFeedError(e: unknown): FeedError {
  if (e instanceof FeedError) return e;
  if (e instanceof CzujkaError) return new FeedError(e.code, e.data);
  const name = (e as { name?: string })?.name;
  if (name === "ZipError") {
    const code = (e as { code: string }).code;
    // the sliced layout check of a zip (V-19) stops on the run's signal: that is a stopped update, not a bad archive
    return new FeedError(code === "zip.aborted" ? "feed.aborted" : code, (e as { detail?: Record<string, unknown> }).detail ?? {});
  }
  return new FeedError("feed.internal", { detail: (e instanceof Error ? e.message : String(e)).slice(0, 300) });
}
