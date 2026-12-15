// Feeds module: sources, adapters, update runner, scheduler, download cache. Factory: createFeeds(core).

import { existsSync } from "node:fs";
import { isAbsolute, join, relative } from "node:path";
import type { Core, DbRollbackResult, DbSnapshots, FeedsModule, Outbound } from "../core/contracts.ts";
import { logEvent, parseJson } from "../core/db.ts";
import { resolveEcosystem } from "../core/ecosystems.ts";
import { CzujkaError, type FeedInfo, type FeedStatus, type FeedUpdateResult } from "../core/types.ts";
import { type FeedDef, FeedError, type FeedRun, type FeedStateRow, type RunTrack, SHRINK, TOUCHED_CAP, toFeedError } from "./adapter.ts";
import { FeedCache } from "./cache.ts";
import { CacheGuard, type CacheVerdict } from "./cache-guard.ts";
import { cvelistFeedDef } from "./cvelist.ts";
import { cweFeedDef } from "./cwe.ts";
import { eolFeedDef, recomputeEol } from "./eol.ts";
import { epssFeedDef } from "./epss.ts";
import { euvdFeedDef } from "./euvd.ts";
import { kevFeedDef } from "./kev.ts";
import { nvdFeedDef } from "./nvd.ts";
import { osvFeedDefs } from "./osv.ts";
import { applicableSnapshot, listSnapshots, pruneSnapshots, rollbackSnapshot, SNAPSHOT_LIMITS, UndoRecorder } from "./snapshot.ts";
import { createOutbound } from "./outbound.ts";
import { SOURCES, allHosts, hostsFor } from "./sources.ts";

export { licenceForAdvisory, idFamily } from "./sources.ts";
export { recomputeEol } from "./eol.ts";

/** Every feed Czujka knows, in display order. */
export function feedDefs(): FeedDef[] {
  return [kevFeedDef(), epssFeedDef(), eolFeedDef(), cweFeedDef(), ...osvFeedDefs(), euvdFeedDef(), nvdFeedDef(), cvelistFeedDef()];
}

/** Retry pauses after consecutive failures (ARCHITEKTURA §5.2), then the normal interval. */
const BACKOFF_MIN = [5, 30, 120];
const TICK_MS = 60_000;
const FIRST_TICK_MS = 5_000;
const PROGRESS_EVERY_MS = 250;

export interface UpdateOptions {
  force?: boolean;
  signal?: AbortSignal;
  /**
   * Let this one run pass the mass-disappearance guard (feed.mass_drop, feed.mass_drop_30d,
   * feed.mass_withdrawn). Only a person's explicit command may set it (CLI flag, panel confirmation), never a
   * scheduler, an agent tool or MCP. Logged as security event feed.shrink_accepted with actor.
   */
  acceptShrink?: boolean;
  /** Audit actor for acceptShrink: "cli", "panel", ... */
  actor?: string;
}

/** Day bucket of the shrink window: [day start ms, highest active count, active ids lost]. */
type WindowRow = [number, number, number];

interface Wrap {
  a?: unknown;
  f?: number;
  h?: string | null;
  g?: string | null;
  w?: WindowRow[];
  /** The last run that changed data had more touched ids than TOUCHED_CAP. */
  t?: boolean;
}

const DAY_MS = 86_400_000;

/** Runner-owned envelope around the adapter cursor. Tolerates any stored shape (old rows, manual edits). */
function readWrap(text: string | null): Wrap {
  const raw = parseJson<Record<string, unknown>>(text, {});
  const o: Wrap = typeof raw === "object" && raw !== null && !Array.isArray(raw) ? { a: raw.a, f: typeof raw.f === "number" ? raw.f : 0 } : {};
  if (typeof raw?.h === "string" || raw?.h === null) o.h = raw.h as string | null;
  if (typeof raw?.g === "string" || raw?.g === null) o.g = raw.g as string | null;
  if (raw?.t === true) o.t = true;
  if (Array.isArray(raw?.w)) {
    o.w = (raw.w as unknown[]).filter(
      (x): x is WindowRow => Array.isArray(x) && x.length === 3 && x.every((v) => typeof v === "number" && Number.isFinite(v) && v >= 0),
    );
  }
  return o;
}

function windowOf(w: WindowRow[] | undefined, now: number): { peak: number; lost: number } {
  const from = now - SHRINK.windowDays * DAY_MS;
  let peak = 0;
  let lost = 0;
  for (const [day, active, l] of w ?? []) {
    if (day + DAY_MS <= from) continue;
    peak = Math.max(peak, active);
    lost += l;
  }
  return { peak, lost };
}

function recordWindow(w: WindowRow[], now: number, active: number, lost: number): WindowRow[] {
  const day = Math.floor(now / DAY_MS) * DAY_MS;
  const out = w.filter(([d]) => d + DAY_MS > now - SHRINK.windowDays * DAY_MS).map((x) => [...x] as WindowRow);
  const last = out.at(-1);
  if (last && last[0] === day) {
    last[1] = Math.max(last[1], active);
    last[2] += lost;
  } else {
    out.push([day, active, lost]);
  }
  return out.slice(-(SHRINK.windowDays + 2));
}

export interface FeedsOptions {
  /** Tests: replace the network layer. */
  outbound?: Outbound;
  /** Tests: replace the feed list. */
  defs?: FeedDef[];
  /**
   * U-11e: inspects a cache folder outside the data folder (links, owners, other writers, foreign entries). ok:false
   * stops the update with feed.cache_insecure. The daemon passes platform's verifyCacheDir. It runs when the quick
   * check before each use (cache-guard.ts) sees the folder changed, and at least every 10 minutes.
   */
  verifyCache?: (dir: string) => Promise<CacheVerdict>;
}

export function createFeeds(core: Core, opts: FeedsOptions = {}): FeedsModule {
  const { db, bus, log } = core;
  const logger = log.child("feeds");
  const defs = opts.defs ?? feedDefs();
  const byId = new Map(defs.map((d) => [d.id, d]));
  const outbound = opts.outbound ?? createOutbound({ db, hostsFor, allHosts });
  // U-11: a cache folder outside the data folder is checked right before each use (cache-guard.ts).
  const guardedRoot = (): string | null => {
    const root = core.setting("cache.dir") || core.paths.cache;
    const rel = relative(core.paths.home, root);
    if (!rel.startsWith("..") && !isAbsolute(rel)) return null; // inside the tightened data folder
    return existsSync(root) ? root : null; // nothing to inspect yet: created by this run, inside an accepted path
  };
  const guard = new CacheGuard({
    root: guardedRoot,
    ...(opts.verifyCache ? { verify: opts.verifyCache } : {}),
    onInsecure: (paths, stage) => logEvent(db, "security", "daemon.cache_insecure", { paths, source: "feed_update", stage }, { level: "warn", actor: "daemon" }),
    onForeign: (paths, count) => logEvent(db, "security", "daemon.cache_foreign", { paths: paths.slice(0, 20), count, source: "feed_update" }, { level: "warn", actor: "daemon" }),
  });
  const cache = new FeedCache(
    () => join(core.setting("cache.dir") || core.paths.cache, "feeds"),
    () => ({ maxBytes: Math.max(1, core.setting("cache.maxMb")) * 1024 * 1024, maxAgeMs: Math.max(1, core.setting("cache.maxAgeDays")) * 86_400_000 }),
    // File times are wall-clock: compare them with the wall clock, not with core.now().
    Date.now,
    () => guard.safe(),
  );
  /** Cleanup with the feeds folder pinned, so it cannot be swapped between the listing and the deletes (U-11). */
  const cleanPinned = (o?: { all?: boolean }) => {
    const pin = guard.pin();
    try {
      return cache.clean(o);
    } finally {
      pin.close();
      guard.wrote();
    }
  };
  // Undo log of the public data per batch of updates (snapshot.ts): what "db rollback" goes back to.
  const snapDir = () => core.paths.snapshots;
  const undo = new UndoRecorder(db, snapDir, core.now, (code, data, level) => logEvent(db, "feed", code, data, { level: level ?? "info" }));
  let rolling = false;
  try {
    pruneSnapshots(snapDir(), core.now());
  } catch {
    // best effort; the next batch prunes again
  }

  // ---------------------------------------------------------------- seed feed_state
  {
    const now = core.now();
    const ins = db.query(
      `INSERT INTO feed_state (feed_id, source_id, label, url, enabled, enabled_by, status, interval_minutes, next_due_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(feed_id) DO UPDATE SET source_id = excluded.source_id, label = excluded.label, url = excluded.url, interval_minutes = excluded.interval_minutes`,
    );
    db.transaction(() => {
      for (const d of defs) ins.run(d.id, d.sourceId, d.label, d.url, d.defaultEnabled ? 1 : 0, d.defaultEnabled ? "default" : null, d.defaultEnabled ? "never" : "disabled", d.intervalMinutes, now);
      // A feed that became default-on in a newer version and that nobody ever switched by hand (enabled_by NULL).
      const on = db.query("UPDATE feed_state SET enabled = 1, enabled_by = 'default', status = 'never', next_due_at = ? WHERE feed_id = ? AND enabled = 0 AND enabled_by IS NULL");
      for (const d of defs) if (d.defaultEnabled) on.run(now, d.id);
      // A run cut by a crash or kill.
      db.run("UPDATE feed_state SET status = 'error', error_code = 'feed.interrupted' WHERE status = 'running'");
      // Feeds no longer known (e.g. an ecosystem dropped for licence reasons) never run again.
      const known = defs.map((d) => d.id);
      db.run(`UPDATE feed_state SET enabled = 0, status = 'disabled' WHERE feed_id NOT IN (${known.map(() => "?").join(",")})`, known);
    })();
  }

  const getState = (id: string) => db.query<FeedStateRow, [string]>("SELECT * FROM feed_state WHERE feed_id = ?").get(id);

  const toInfo = (row: FeedStateRow, now: number): FeedInfo => {
    let status = row.status as FeedStatus;
    if (!row.enabled) status = "disabled";
    else if ((status === "ok" || status === "error") && row.last_success_at !== null && now - row.last_success_at > 3 * row.interval_minutes * 60_000) status = "stale";
    return {
      id: row.feed_id,
      sourceId: row.source_id,
      label: row.label,
      enabled: !!row.enabled,
      enabledBy: (row.enabled_by as FeedInfo["enabledBy"]) ?? null,
      url: row.url,
      status,
      records: row.records,
      bytes: row.bytes,
      sha256: row.sha256,
      lastAttemptAt: row.last_attempt_at,
      lastSuccessAt: row.last_success_at,
      lastChangedAt: row.last_changed_at,
      nextDueAt: row.next_due_at,
      errorCode: row.error_code,
      errorDetail: row.error_detail,
      intervalMinutes: row.interval_minutes,
      touchedTruncated: readWrap(row.cursor).t === true,
    };
  };

  // ---------------------------------------------------------------- runner (one at a time)
  let chain: Promise<unknown> = Promise.resolve();
  let running = 0;

  const empty = (feedId: string, outcome: FeedUpdateResult["outcome"], code?: string, detail?: string): FeedUpdateResult => ({
    feedId, outcome, records: 0, added: 0, changed: 0, removed: 0, bytes: 0, durationMs: 0, touchedAdvisories: [], touchedTruncated: false,
    ...(code ? { errorCode: code } : {}), ...(detail ? { errorDetail: detail } : {}),
  });

  const runOne = async (feedId: string, o: UpdateOptions): Promise<FeedUpdateResult> => {
    const def = byId.get(feedId);
    if (!def) return empty(feedId, "error", "feed.unknown");
    const state = getState(feedId);
    if (!state) return empty(feedId, "error", "feed.unknown");
    if (!state.enabled) return empty(feedId, "skipped", "feed.disabled");

    const started = core.now();
    running++;
    db.run("UPDATE feed_state SET status = 'running', last_attempt_at = ? WHERE feed_id = ?", [started, feedId]);
    bus.emit("feed.started", { feedId });
    const wrap = readWrap(state.cursor);
    const track: RunTrack = {
      // Rows from before this field existed: the cache file's hash is unknown (not verified on 304), and the
      // "same bytes" reference is the hash column, which until then always held the last imported dump.
      fileSha: wrap.h !== undefined ? wrap.h : null,
      goodSha: wrap.g !== undefined ? wrap.g : state.sha256,
      downloaded: null,
      accepted: null,
    };
    let truncated = wrap.t === true;
    const saveWrap = (a: unknown, f: number, w: WindowRow[], good: string | null) =>
      JSON.stringify({ a: a ?? null, f, h: track.fileSha, g: good, w, ...(truncated ? { t: true } : {}) });
    let lastEmit = 0;
    let lastPhase = "";
    const run: FeedRun = {
      core,
      db,
      outbound,
      def,
      state,
      force: !!o.force,
      signal: o.signal,
      cacheDir: cache.path(),
      cursor: wrap.a ?? null,
      now: started,
      progress: (phase, done, total) => {
        undo.checkSize();
        const t = Date.now();
        if (phase === lastPhase && t - lastEmit < PROGRESS_EVERY_MS && done !== total) return;
        lastEmit = t;
        lastPhase = phase;
        bus.emit("feed.progress", { feedId, phase, done, total });
      },
      hold: (f) => cache.hold(f),
      acceptShrink: !!o.acceptShrink,
      actor: o.actor ?? "daemon",
      window: windowOf(wrap.w, started),
      track,
      ...(guardedRoot() !== null ? { cacheGuard: guard } : {}),
    };
    let result: FeedUpdateResult;
    // U-11: the feeds folder (and every folder above it) cannot be renamed or deleted while the run uses it (Windows)
    let pin: { close(): void } = { close() {} };
    try {
      await guard.check("run");
      const created = !existsSync(cache.path());
      cache.dir();
      if (created) guard.wrote(true);
      pin = guard.pin();
      await undo.beforeFeed(feedId);
      const res = await def.adapter.run(run);
      const now = core.now();
      const updated = res.outcome === "updated";
      undo.afterFeed(feedId, updated);
      // A cut touched list means "re-match everything": consumers must not narrow to it.
      const cut = res.touchedTruncated ?? res.touched.length >= TOUCHED_CAP;
      if (updated) truncated = cut;
      // A shrink a person accepted becomes the new baseline; otherwise the run joins the 30-day window.
      const w = res.active !== undefined ? recordWindow(track.accepted ? [] : (wrap.w ?? []), now, res.active, track.accepted ? 0 : (res.lost ?? 0)) : (wrap.w ?? []);
      db.run(
        `UPDATE feed_state SET status = 'ok', records = ?, last_success_at = ?, next_due_at = ?, error_code = NULL, error_detail = NULL,
           etag = ?, last_modified = ?, sha256 = ?, bytes = ?, last_changed_at = ?, cursor = ? WHERE feed_id = ?`,
        [
          res.records,
          now,
          now + def.intervalMinutes * 60_000,
          res.etag !== undefined ? res.etag : state.etag,
          res.lastModified !== undefined ? res.lastModified : state.last_modified,
          res.sha256 !== undefined ? res.sha256 : state.sha256,
          updated && res.bytes > 0 ? res.bytes : state.bytes,
          updated ? now : state.last_changed_at,
          saveWrap(res.cursor !== undefined ? res.cursor : wrap.a, 0, w, track.downloaded ?? track.goodSha),
          feedId,
        ],
      );
      result = {
        feedId,
        outcome: res.outcome,
        records: res.records,
        added: res.added,
        changed: res.changed,
        removed: res.removed,
        bytes: res.bytes,
        durationMs: now - started,
        touchedAdvisories: res.touched,
        touchedTruncated: cut,
      };
      logEvent(db, "feed", updated ? "feed.updated" : "feed.unchanged", {
        feedId, records: res.records, added: res.added, changed: res.changed, removed: res.removed, invalid: res.invalid ?? 0, bytes: res.bytes, ms: now - started,
        ...(res.active !== undefined ? { active: res.active, lost: res.lost ?? 0 } : {}),
        ...(track.accepted ? { acceptedShrink: track.accepted } : {}),
        ...(cut ? { touchedTruncated: true, touched: res.touched.length } : {}),
      });
    } catch (e) {
      const fe = toFeedError(e);
      const now = core.now();
      undo.afterFeed(feedId, false);
      if (fe.code === "feed.aborted") {
        // Shutdown or a user's cancel is not a failure: no backoff, no warning. The feed is simply due again.
        // The cache file may already be a new download: keep its hash.
        db.run("UPDATE feed_state SET status = ?, next_due_at = ?, cursor = ? WHERE feed_id = ?", [
          state.last_success_at ? "ok" : "never",
          now,
          saveWrap(wrap.a, wrap.f ?? 0, wrap.w ?? [], track.goodSha),
          feedId,
        ]);
        // the finally block below releases the slot and the cache
        return { ...empty(feedId, "skipped", fe.code), records: state.records, durationMs: now - started };
      }
      const fails = (wrap.f ?? 0) + 1;
      const pause = Math.min(BACKOFF_MIN[fails - 1] ?? def.intervalMinutes, def.intervalMinutes);
      const stale = state.last_success_at !== null && now - state.last_success_at > 3 * def.intervalMinutes * 60_000;
      const detail = JSON.stringify(fe.detail).slice(0, 500);
      db.run("UPDATE feed_state SET status = ?, error_code = ?, error_detail = ?, next_due_at = ?, cursor = ? WHERE feed_id = ?", [
        stale ? "stale" : "error",
        fe.code,
        detail,
        now + pause * 60_000,
        // A refused package never becomes the "same bytes" reference (goodSha), but the file on disk is it.
        saveWrap(wrap.a, fails, wrap.w ?? [], track.goodSha),
        feedId,
      ]);
      logEvent(db, "feed", "feed.failed", { feedId, code: fe.code, detail: fe.detail, fails }, { level: "warn" });
      logger.warn("feed failed", { feedId, code: fe.code });
      result = { ...empty(feedId, "error", fe.code, detail), records: state.records, durationMs: now - started };
    } finally {
      running--;
      cache.releaseAll();
    }
    try {
      cache.clean();
    } catch {
      // cleanup is best effort
    } finally {
      pin.close();
      guard.wrote();
    }
    bus.emit("feed.finished", result);
    return result;
  };

  const update = (feedId: string, o: UpdateOptions = {}): Promise<FeedUpdateResult> => {
    // Everything queued together is one batch for the undo log (one snapshot).
    undo.hold();
    const p = chain.then(
      () => runOne(feedId, o),
      () => runOne(feedId, o),
    );
    const done = p.finally(() => undo.release());
    chain = done.catch(() => undefined);
    return done.catch((e) => empty(feedId, "error", toFeedError(e).code));
  };

  const updateAll = async (o: { force?: boolean; signal?: AbortSignal } = {}): Promise<FeedUpdateResult[]> => {
    undo.hold();
    try {
      return await updateDue(o);
    } finally {
      undo.release();
    }
  };

  const updateDue = async (o: { force?: boolean; signal?: AbortSignal }): Promise<FeedUpdateResult[]> => {
    const out: FeedUpdateResult[] = [];
    // npm is ~70% of the default download and minutes of import: run it last, so that the first answers
    // (KEV, EPSS, end-of-life, the smaller ecosystems) are there within seconds of the first start. The optional
    // CVE-level feeds (NVD, CVE List) only enrich: after everything else.
    const late = (id: string) => (id === "osv:npm" ? 1 : id === "nvd" || id === "cvelist" ? 2 : 0);
    const order = [...defs].sort((x, y) => late(x.id) - late(y.id));
    for (const d of order) {
      if (o.signal?.aborted) break;
      const st = getState(d.id);
      if (!st?.enabled) continue;
      if (!o.force && st.next_due_at !== null && st.next_due_at > core.now()) continue;
      // Never acceptShrink here: accepting a drop is a decision about one feed, made by a person.
      out.push(await update(d.id, { force: o.force, signal: o.signal }));
    }
    return out;
  };

  const setEnabled = (feedId: string, enabled: boolean, by: "user" | "auto"): FeedInfo => {
    const def = byId.get(feedId);
    const st = getState(feedId);
    if (!def || !st) throw new CzujkaError("feed.unknown", 404, { feedId });
    if (enabled && by === "auto" && !def.auto) throw new CzujkaError("feed.needs_user_consent", 409, { feedId });
    const now = core.now();
    if (enabled) {
      db.run("UPDATE feed_state SET enabled = 1, enabled_by = ?, status = ?, next_due_at = ? WHERE feed_id = ?", [by, st.last_success_at ? "ok" : "never", now, feedId]);
    } else {
      db.run("UPDATE feed_state SET enabled = 0, enabled_by = ?, status = 'disabled' WHERE feed_id = ?", [by, feedId]);
    }
    logEvent(db, "feed", enabled ? "feed.enabled" : "feed.disabled", { feedId, by });
    return toInfo(getState(feedId)!, now);
  };

  // ---------------------------------------------------------------- snapshots and rollback
  const snapshots = (): DbSnapshots => {
    const items = listSnapshots(snapDir());
    const next = applicableSnapshot(db, snapDir());
    return {
      dir: snapDir(),
      bytes: items.reduce((n, s) => n + s.bytes, 0),
      keep: SNAPSHOT_LIMITS.keep,
      maxBytes: SNAPSHOT_LIMITS.maxBytes,
      maxAgeDays: SNAPSHOT_LIMITS.maxAgeDays,
      items: items.map((s) => ({ id: s.id, createdAt: s.createdAt, feeds: s.feeds, rows: s.rows, bytes: s.bytes, applicable: s.id === next?.id })),
    };
  };

  const rollback = (o: { actor: string }): Promise<DbRollbackResult> => {
    if (running > 0 || undo.active || rolling) return Promise.reject(new CzujkaError("feeds.busy", 409, {}));
    if (!applicableSnapshot(db, snapDir())) return Promise.reject(new CzujkaError("db.no_snapshot", 409, {}));
    rolling = true;
    const p = chain.then(async () => {
      try {
        const r = await rollbackSnapshot(db, snapDir(), core.now());
        try {
          recomputeEol(db, core.now());
        } catch {
          // end-of-life tables may be empty
        }
        const result: DbRollbackResult = {
          snapshotId: r.snapshot.id,
          createdAt: r.snapshot.createdAt,
          feeds: r.snapshot.feeds,
          restoredRows: r.restoredRows,
          advisories: r.advisories,
          durationMs: Math.round(r.durationMs),
        };
        logEvent(db, "admin", "db.rolled_back", { ...result }, { actor: o.actor, level: "warn" });
        bus.emit("db.restored", result);
        return result;
      } finally {
        rolling = false;
      }
    });
    chain = p.catch(() => undefined);
    return p;
  };

  // ---------------------------------------------------------------- scheduler
  let timer: ReturnType<typeof setInterval> | null = null;
  let first: ReturnType<typeof setTimeout> | null = null;
  let schedulerAbort: AbortController | null = null;
  let ticking = false;
  let eolDay = "";
  let lastClean = 0;

  const tick = async () => {
    if (ticking || !schedulerAbort) return;
    ticking = true;
    const signal = schedulerAbort.signal;
    try {
      const now = core.now();
      const day = new Date(now).toISOString().slice(0, 10);
      if (day !== eolDay) {
        eolDay = day;
        try {
          recomputeEol(db, now);
        } catch {
          // table may be empty or busy; next day again
        }
      }
      if (now - lastClean > 3_600_000) {
        lastClean = now;
        try {
          cleanPinned();
        } catch {
          // best effort
        }
        try {
          pruneSnapshots(snapDir(), now, undo.active);
        } catch {
          // best effort
        }
      }
      if (!core.setting("feeds.autoUpdate") || running > 0) return;
      await updateAll({ signal });
    } finally {
      ticking = false;
    }
  };

  const kick = () => {
    if (!schedulerAbort) return;
    setTimeout(() => void tick(), 1_000).unref?.();
  };

  return {
    sources: () => SOURCES.map((s) => ({ ...s, hosts: [...s.hosts] })),
    list: () => {
      const now = core.now();
      return defs.map((d) => getState(d.id)).filter((r): r is FeedStateRow => !!r).map((r) => toInfo(r, now));
    },
    update,
    updateAll,
    setEnabled,
    // Never switches a feed on. The set of downloads must not depend on what a project contains: otherwise a
    // network observer learns the user's stack from which dump gets fetched right after a scan. Every feed
    // with a clear licence is on by default; a feed that is off is off by a person's choice (or waits for
    // consent: Debian, Ubuntu). Always returns [] (nothing was switched on); callers read list() to tell the
    // user which answers are partial (warning feed_disabled_by_user).
    ensureEcosystems: (ecosystems: string[]) => {
      for (const name of new Set(ecosystems)) {
        const eco = resolveEcosystem(name);
        if (!eco) continue;
        const id = `osv:${eco.id}`;
        const def = byId.get(id);
        const st = getState(id);
        if (!def || !st || st.enabled) continue;
        // Licence or size needs a human decision; the panel offers it from this event.
        if (!def.auto) logEvent(db, "feed", "feed.needs_user_consent", { feedId: id });
      }
      return [];
    },
    startScheduler: () => {
      if (timer) return;
      schedulerAbort = new AbortController();
      first = setTimeout(() => void tick(), FIRST_TICK_MS);
      timer = setInterval(() => void tick(), TICK_MS);
      first.unref?.();
      timer.unref?.();
    },
    stopScheduler: () => {
      if (first) clearTimeout(first);
      if (timer) clearInterval(timer);
      first = null;
      timer = null;
      schedulerAbort?.abort();
      schedulerAbort = null;
    },
    isBusy: () => running > 0 || rolling,
    snapshots,
    rollback,
    cacheInfo: () => cache.info(),
    cleanCache: (o?: { all?: boolean }) => cleanPinned(o),
    outbound,
  };
}
