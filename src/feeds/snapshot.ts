// Snapshot of the public data before a feed update, and rollback to it.
//
// Public and private tables share one database file, and the full-text index cannot be copied row by row, so a
// snapshot is not a copy of the file. It is an undo log: while a batch of feed updates runs, temporary triggers
// write the first old image of every public row the batch changes (and the key of every row it adds) into a
// separate SQLite file. EPSS swaps its whole table, so its previous table is copied once before its run. A batch
// that changed nothing leaves no file. Rollback deletes the keys the batch touched, puts the old images back,
// rebuilds the full-text rows of those advisories and returns feed_state to what it was. Private tables
// (projects, findings, settings, events) are never written to the undo file and never restored.
//
// Files: <paths.snapshots>/undo-<ms>-<hex>.db (only this module's pattern is ever deleted). Limits: the newest
// SNAPSHOT_LIMITS.keep files, each at most maxBytes (a batch that would need more keeps no snapshot), none older
// than maxAgeDays. A chain: meta data.version changes with every recorded batch; a snapshot applies only while
// the database is still at the state it recorded ("after"), so rollbacks go back one batch at a time.
// V-12: every finished file is registered in the main database (meta "snapshot.<id>": size and SHA-256); a file in
// the folder that is not registered, or whose bytes differ, is never listed and never restored.

import { Database } from "bun:sqlite";
import { closeSync, existsSync, mkdirSync, openSync, readdirSync, readSync, renameSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import { shortenMalDetails } from "../core/advisory-text.ts";
import type { Db } from "../core/db.ts";
import { CzujkaError, type EpssRow } from "../core/types.ts";
import { replaceEpss } from "./epss.ts";
import { ftsRowid } from "./osv-store.ts";

export const SNAPSHOT_LIMITS = { keep: 2, maxBytes: 256 * 1024 * 1024, maxAgeDays: 30 } as const;
/** After a rollback the feeds it covered wait this long before the scheduler fetches them again. */
export const ROLLBACK_HOLD_MS = 24 * 3_600_000;

const FILE_RE = /^undo-(\d{13})-([0-9a-f]{8})\.db$/;
const PART_RE = /^undo-\d{13}-[0-9a-f]{8}\.db\.part(-journal)?$/;
const SCHEMA = "czujka_undo";
const FORMAT = "1";

/** Public tables recorded row by row, parents first (restore inserts in this order, deletes in reverse). */
const TRACKED = ["advisory", "advisory_feed", "alias", "affected", "reference", "advisory_tombstone", "kev", "eol_product", "eol", "euvd", "cwe", "cve_info", "cve_cpe", "feed_state"] as const;
/** feed_state columns a rollback puts back; enabled, enabled_by, interval and labels stay as the user set them. */
const FEED_STATE_DATA = ["status", "etag", "last_modified", "sha256", "bytes", "records", "last_attempt_at", "last_success_at", "last_changed_at", "error_code", "error_detail", "cursor"];

interface Spec {
  table: string;
  cols: string[];
  /** Key columns in the undo tables; ["_rid"] for a table without a primary key (rowid). */
  key: string[];
  rowid: boolean;
}

export interface SnapshotMeta {
  id: string;
  file: string;
  createdAt: number;
  before: string;
  after: string;
  schema: number;
  feeds: string[];
  rows: number;
  bytes: number;
}

const q = (s: string) => `"${s.replace(/"/g, '""')}"`;

function tableSpec(db: Db, table: string): Spec | null {
  const info = db.query<{ name: string; pk: number }, []>(`PRAGMA main.table_info(${q(table)})`).all();
  if (info.length === 0) return null;
  const pk = info.filter((c) => c.pk > 0).sort((a, b) => a.pk - b.pk).map((c) => c.name);
  return { table, cols: info.map((c) => c.name), key: pk.length ? pk : ["_rid"], rowid: pk.length === 0 };
}

function dataVersion(db: Db): string {
  const v = db.query<{ value: string }, [string]>("SELECT value FROM meta WHERE key = ?").get("data.version")?.value;
  if (v) return v;
  const fresh = randomId();
  setVersion(db, fresh);
  return fresh;
}

function setVersion(db: Db, v: string): void {
  db.run("INSERT INTO meta (key, value) VALUES ('data.version', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", [v]);
}

/** Hashes already computed, by path, size and change time (the panel lists snapshots often). */
const hashMemo = new Map<string, string>();

/** SHA-256 of a file in hex, read in chunks (a snapshot is at most SNAPSHOT_LIMITS.maxBytes). */
function sha256File(file: string, memo = true): string {
  const st = statSync(file);
  const memoKey = `${file}\u0000${st.size}\u0000${st.mtimeMs}\u0000${st.ctimeMs}`;
  const known = memo ? hashMemo.get(memoKey) : undefined;
  if (known) return known;
  const h = new Bun.CryptoHasher("sha256");
  const fd = openSync(file, "r");
  try {
    const buf = Buffer.allocUnsafe(1024 * 1024);
    for (let n = readSync(fd, buf); n > 0; n = readSync(fd, buf)) h.update(buf.subarray(0, n));
  } finally {
    closeSync(fd);
  }
  const out = h.digest("hex");
  if (hashMemo.size > 50) hashMemo.clear();
  hashMemo.set(memoKey, out);
  return out;
}

const REG_PREFIX = "snapshot.";

/** V-12: records a finished snapshot file (size and SHA-256) in the main database. */
function register(db: Db, id: string, file: string): void {
  db.run("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", [REG_PREFIX + id, JSON.stringify({ bytes: statSync(file).size, sha256: sha256File(file) })]);
}

/** V-12: whether the file is the one Czujka wrote for this id (registered, same size and hash). */
function registered(db: Db, s: SnapshotMeta, memo = true): boolean {
  const raw = db.query<{ value: string }, [string]>("SELECT value FROM meta WHERE key = ?").get(REG_PREFIX + s.id)?.value;
  if (!raw) return false;
  try {
    const r = JSON.parse(raw) as { bytes?: unknown; sha256?: unknown };
    return r.bytes === s.bytes && typeof r.sha256 === "string" && r.sha256 === sha256File(s.file, memo);
  } catch {
    return false;
  }
}

/** Registry rows of snapshot files that are gone (pruned, applied, removed by hand). */
function forgetGone(db: Db, dir: string): void {
  const have = new Set(listSnapshots(dir).map((s) => REG_PREFIX + s.id));
  for (const { key } of db.query<{ key: string }, [string]>("SELECT key FROM meta WHERE key LIKE ? || '%'").all(REG_PREFIX)) if (!have.has(key)) db.run("DELETE FROM meta WHERE key = ?", [key]);
}

function randomId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(4)), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Reads a finished snapshot's meta; null when the file is not one of ours or is damaged. */
function readMeta(dir: string, name: string): SnapshotMeta | null {
  const m = FILE_RE.exec(name);
  if (!m) return null;
  const file = join(dir, name);
  try {
    const u = new Database(file, { readonly: true });
    try {
      const kv = new Map(u.query<{ key: string; value: string }, []>("SELECT key, value FROM m").all().map((r) => [r.key, r.value]));
      if (kv.get("format") !== FORMAT) return null;
      return {
        id: `${m[1]}-${m[2]}`,
        file,
        createdAt: Number(kv.get("createdAt")),
        before: kv.get("before") ?? "",
        after: kv.get("after") ?? "",
        schema: Number(kv.get("schema")),
        feeds: JSON.parse(kv.get("feeds") ?? "[]") as string[],
        rows: Number(kv.get("rows") ?? 0),
        bytes: statSync(file).size,
      };
    } finally {
      u.close();
    }
  } catch {
    return null;
  }
}

/**
 * Records undo images while feed updates run. hold() before a run is queued, release() after it ended: the
 * window spans everything queued together (one "update all" is one snapshot).
 */
export class UndoRecorder {
  private refs = 0;
  private open = false;
  private file = "";
  private specs: Spec[] = [];
  private before = "";
  private feeds = new Set<string>();
  private wholeEpss = false;
  private overflow = false;
  private triggers: string[] = [];
  private lastSizeCheck = 0;
  private createdAt = 0;

  constructor(
    private db: Db,
    private dir: () => string,
    private now: () => number,
    private onEvent: (code: string, data: Record<string, unknown>, level?: "info" | "warn") => void,
  ) {}

  /** True while a window is open (feeds queued or running). */
  get active(): boolean {
    return this.refs > 0;
  }

  hold(): void {
    if (this.refs++ === 0) {
      try {
        this.start();
      } catch (e) {
        this.abandon();
        this.onEvent("db.snapshot_skipped", { reason: "start_failed", detail: e instanceof Error ? e.message.slice(0, 200) : String(e) }, "warn");
      }
    }
  }

  release(): void {
    if (this.refs === 0) return;
    if (--this.refs > 0) return;
    try {
      this.finish();
    } catch (e) {
      this.abandon();
      this.onEvent("db.snapshot_skipped", { reason: "finish_failed", detail: e instanceof Error ? e.message.slice(0, 200) : String(e) }, "warn");
    }
  }

  /** Before a feed's adapter runs. EPSS replaces its whole table: copy the previous one first (in slices). */
  async beforeFeed(feedId: string): Promise<void> {
    if (!this.open || this.overflow || feedId !== "epss" || this.wholeEpss) return;
    const db = this.db;
    db.run(`CREATE TABLE IF NOT EXISTS ${SCHEMA}.w_epss (cve_id TEXT PRIMARY KEY, score REAL, percentile REAL, date TEXT) WITHOUT ROWID`);
    const ins = db.query<{ last: string | null }, [string]>(
      `INSERT INTO ${SCHEMA}.w_epss SELECT cve_id, score, percentile, date FROM main.epss WHERE cve_id > ? ORDER BY cve_id LIMIT 20000 RETURNING cve_id AS last`,
    );
    let cursor = "";
    for (;;) {
      let last: string | null = null;
      db.transaction(() => {
        for (const r of ins.all(cursor)) if (last === null || r.last! > last) last = r.last;
      }).immediate();
      if (last === null) break;
      cursor = last;
      if (this.checkSize(true)) return;
      await new Promise<void>((r) => setImmediate(r));
    }
    this.wholeEpss = true;
  }

  /** After a feed's run: remembers which feeds changed data; drops the EPSS copy when EPSS did not change. */
  afterFeed(feedId: string, updated: boolean): void {
    if (!this.open) return;
    if (updated) this.feeds.add(feedId);
    else if (feedId === "epss" && this.wholeEpss) {
      this.db.run(`DROP TABLE IF EXISTS ${SCHEMA}.w_epss`);
      this.wholeEpss = false;
    }
  }

  /** Cheap size check (from progress callbacks). Over the limit the batch keeps no snapshot. */
  checkSize(force = false): boolean {
    if (!this.open || this.overflow) return this.overflow;
    const t = Date.now();
    if (!force && t - this.lastSizeCheck < 1000) return false;
    this.lastSizeCheck = t;
    const pages = this.db.query<{ page_count: number }, []>(`PRAGMA ${SCHEMA}.page_count`).get()?.page_count ?? 0;
    const size = this.db.query<{ page_size: number }, []>(`PRAGMA ${SCHEMA}.page_size`).get()?.page_size ?? 4096;
    if (pages * size > SNAPSHOT_LIMITS.maxBytes) {
      this.overflow = true;
      this.dropTriggers();
      this.onEvent("db.snapshot_skipped", { reason: "too_big", maxBytes: SNAPSHOT_LIMITS.maxBytes }, "warn");
    }
    return this.overflow;
  }

  private start(): void {
    const db = this.db;
    if (!db.filename || db.filename === ":memory:") return;
    // nothing imported yet: nothing to go back to
    if (!db.query("SELECT 1 FROM feed_state WHERE last_success_at IS NOT NULL LIMIT 1").get()) return;
    const dir = this.dir();
    mkdirSync(dir, { recursive: true });
    // strictly newer than the newest snapshot, so the newest-first order follows the chain even within one ms
    this.createdAt = Math.max(this.now(), (listSnapshots(dir)[0]?.createdAt ?? 0) + 1);
    this.file = join(dir, `undo-${String(this.createdAt).padStart(13, "0")}-${randomId()}.db.part`);
    db.run(`ATTACH DATABASE ? AS ${SCHEMA}`, [this.file]);
    this.open = true;
    db.run(`PRAGMA ${SCHEMA}.journal_mode = MEMORY`);
    db.run(`PRAGMA ${SCHEMA}.synchronous = OFF`);
    db.run(`CREATE TABLE ${SCHEMA}.m (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID`);
    this.specs = TRACKED.map((t) => tableSpec(db, t)).filter((s): s is Spec => !!s);
    this.before = dataVersion(db);
    this.feeds.clear();
    this.wholeEpss = false;
    this.overflow = false;
    for (const s of this.specs) {
      const keyDef = s.key.map(q).join(", ");
      const oCols = [...(s.rowid ? ["_rid"] : []), ...s.cols];
      db.run(`CREATE TABLE ${SCHEMA}.${q("k_" + s.table)} (${keyDef}, PRIMARY KEY (${keyDef})) WITHOUT ROWID`);
      db.run(`CREATE TABLE ${SCHEMA}.${q("o_" + s.table)} (${oCols.map(q).join(", ")}, PRIMARY KEY (${keyDef})) WITHOUT ROWID`);
      const keyOf = (row: "OLD" | "NEW") => (s.rowid ? [`${row}.rowid`] : s.key.map((k) => `${row}.${q(k)}`));
      const k = `${SCHEMA}.${q("k_" + s.table)}`;
      // Upsert DO NOTHING, not OR IGNORE: the OR clause of the statement that fires a trigger (an upsert's
      // ON CONFLICT DO UPDATE, UPDATE OR REPLACE) overrides an OR clause inside the trigger, but not an upsert
      // clause. A NOT EXISTS guard works too, but costs ~0.1 ms per row (5x slower feed imports).
      // INSERT OR REPLACE over an existing row deletes it without firing the DELETE trigger (recursive_triggers
      // is off): no writer of the tracked tables uses it, and a new one must not.
      const saveOld = `INSERT INTO ${SCHEMA}.${q("o_" + s.table)} VALUES (${[...(s.rowid ? ["OLD.rowid"] : []), ...s.cols.map((c) => `OLD.${q(c)}`)].join(", ")})
        ON CONFLICT DO NOTHING;
        INSERT INTO ${k} VALUES (${keyOf("OLD").join(", ")}) ON CONFLICT DO NOTHING;`;
      const touchNew = `INSERT INTO ${k} VALUES (${keyOf("NEW").join(", ")}) ON CONFLICT DO NOTHING;`;
      const name = (op: string) => q(`czujka_undo_${s.table}_${op}`);
      db.run(`CREATE TEMP TRIGGER ${name("u")} BEFORE UPDATE ON main.${q(s.table)} BEGIN ${saveOld} ${touchNew} END`);
      db.run(`CREATE TEMP TRIGGER ${name("d")} BEFORE DELETE ON main.${q(s.table)} BEGIN ${saveOld} END`);
      db.run(`CREATE TEMP TRIGGER ${name("i")} AFTER INSERT ON main.${q(s.table)} BEGIN ${touchNew} END`);
      this.triggers.push(name("u"), name("d"), name("i"));
    }
  }

  private dropTriggers(): void {
    for (const t of this.triggers) this.db.run(`DROP TRIGGER IF EXISTS temp.${t}`);
    this.triggers = [];
  }

  private abandon(): void {
    try {
      this.dropTriggers();
    } catch {
      // the connection may be closing
    }
    if (this.open) {
      try {
        this.db.run(`DETACH DATABASE ${SCHEMA}`);
      } catch {
        // not attached
      }
    }
    this.open = false;
    if (this.file) rmSync(this.file, { force: true });
    this.file = "";
  }

  private finish(): void {
    if (!this.open) return;
    this.dropTriggers();
    const db = this.db;
    if (this.overflow || this.feeds.size === 0) {
      this.abandon();
      return;
    }
    let rows = 0;
    for (const s of this.specs) rows += db.query<{ n: number }, []>(`SELECT count(*) AS n FROM ${SCHEMA}.${q("k_" + s.table)}`).get()!.n;
    if (this.wholeEpss) rows += db.query<{ n: number }, []>(`SELECT count(*) AS n FROM ${SCHEMA}.w_epss`).get()!.n;
    const after = randomId();
    const createdAt = this.createdAt;
    const schema = db.query<{ user_version: number }, []>("PRAGMA main.user_version").get()!.user_version;
    const feeds = [...this.feeds].sort();
    db.transaction(() => {
      const put = db.query(`INSERT INTO ${SCHEMA}.m (key, value) VALUES (?, ?)`);
      put.run("format", FORMAT);
      put.run("before", this.before);
      put.run("after", after);
      put.run("createdAt", String(createdAt));
      put.run("schema", String(schema));
      put.run("feeds", JSON.stringify(feeds));
      put.run("rows", String(rows));
      put.run("epss", this.wholeEpss ? "1" : "0");
      setVersion(db, after);
    })();
    db.run(`DETACH DATABASE ${SCHEMA}`);
    this.open = false;
    const done = this.file.replace(/\.part$/, "");
    renameSync(this.file, done);
    this.file = "";
    const id = done.split(/[\\/]/).pop()!.replace(/^undo-|\.db$/g, "");
    register(db, id, done);
    this.onEvent("db.snapshot_taken", { id, feeds, rows, bytes: statSync(done).size });
    pruneSnapshots(this.dir(), this.now());
    forgetGone(db, this.dir());
  }
}

/** Finished snapshots, newest first. */
export function listSnapshots(dir: string): SnapshotMeta[] {
  if (!existsSync(dir)) return [];
  const out: SnapshotMeta[] = [];
  for (const name of readdirSync(dir)) {
    const m = readMeta(dir, name);
    if (m) out.push(m);
  }
  return out.sort((a, b) => b.createdAt - a.createdAt || (b.id < a.id ? -1 : 1));
}

/**
 * Keeps the newest SNAPSHOT_LIMITS.keep snapshots younger than maxAgeDays; removes the rest, damaged files and
 * leftovers of an interrupted batch (*.part). Touches only this module's file names.
 */
export function pruneSnapshots(dir: string, now: number, recording = false): { removed: number } {
  if (!existsSync(dir)) return { removed: 0 };
  let removed = 0;
  const keep = new Set(
    listSnapshots(dir)
      .filter((s) => now - s.createdAt <= SNAPSHOT_LIMITS.maxAgeDays * 86_400_000)
      .slice(0, SNAPSHOT_LIMITS.keep)
      .map((s) => s.file),
  );
  for (const name of readdirSync(dir)) {
    const file = join(dir, name);
    if ((FILE_RE.test(name) && !keep.has(file)) || (!recording && PART_RE.test(name))) {
      try {
        rmSync(file, { force: true });
        removed++;
      } catch {
        // in use; next time
      }
    }
  }
  return { removed };
}

export interface RollbackOutcome {
  snapshot: SnapshotMeta;
  restoredRows: number;
  advisories: number;
  durationMs: number;
}

/** The snapshot a rollback would apply now (its "after" is the current data version), or null. */
export function applicableSnapshot(db: Db, dir: string): SnapshotMeta | null {
  const v = db.query<{ value: string }, [string]>("SELECT value FROM meta WHERE key = ?").get("data.version")?.value;
  if (!v) return null;
  // V-12: only a file Czujka registered when it wrote it, with the same bytes
  return listSnapshots(dir).find((s) => s.after === v && registered(db, s)) ?? null;
}

/**
 * Puts the public data back to the state before the newest recorded batch. Private tables are not touched.
 * EPSS (when the batch changed it) comes back first through the same staged swap as an import; everything else
 * in one transaction. The applied snapshot file is removed, so the one before it becomes applicable.
 */
export async function rollbackSnapshot(db: Db, dir: string, now: number): Promise<RollbackOutcome> {
  const t0 = performance.now();
  const snap = applicableSnapshot(db, dir);
  // the bytes hashed again right before they are used (no memo)
  if (!snap || !registered(db, snap, false)) throw new CzujkaError("db.no_snapshot", 409, {});
  const schema = db.query<{ user_version: number }, []>("PRAGMA main.user_version").get()!.user_version;
  if (snap.schema !== schema) throw new CzujkaError("db.snapshot_incompatible", 409, { snapshotSchema: snap.schema, schema });
  // integrity first: a damaged file must not half-restore
  {
    const u = new Database(snap.file, { readonly: true });
    try {
      const ok = u.query<{ quick_check: string }, []>("PRAGMA quick_check").get()?.quick_check;
      if (ok !== "ok") throw new CzujkaError("db.snapshot_damaged", 409, {});
    } finally {
      u.close();
    }
  }
  db.run(`ATTACH DATABASE ? AS ${SCHEMA}`, [snap.file]);
  let restoredRows = 0;
  let advisories = 0;
  try {
    const has = (t: string) => !!db.query(`SELECT 1 FROM ${SCHEMA}.sqlite_master WHERE type = 'table' AND name = ?`).get(t);
    if (has("w_epss")) {
      const rows = db
        .query<EpssRow, []>(`SELECT cve_id AS cveId, score, percentile, date FROM ${SCHEMA}.w_epss`)
        .all();
      await replaceEpss(db, rows, new Map());
      restoredRows += rows.length;
    }
    const specs = TRACKED.map((t) => tableSpec(db, t)).filter((s): s is Spec => !!s && has("k_" + s.table) && has("o_" + s.table));
    const ids = has("k_advisory") ? db.query<{ id: string }, []>(`SELECT id FROM ${SCHEMA}.k_advisory`).all().map((r) => r.id) : [];
    advisories = ids.length;
    db.transaction(() => {
      // full-text rows of the advisories the batch touched go first (their mapping lives in adv_search)
      const map = db.query<{ r: string | null }, [string]>("SELECT CAST(fts AS TEXT) AS r FROM adv_search WHERE id = ?");
      const delFts = db.query("DELETE FROM advisory_fts WHERE rowid = CAST(? AS INTEGER)");
      for (const id of ids) {
        const r = map.get(id)?.r;
        if (r && r !== "0") delFts.run(r);
        delFts.run(String(ftsRowid(id)));
      }
      for (const s of [...specs].reverse()) {
        if (s.table === "feed_state") continue;
        const keys = s.key.map(q).join(", ");
        const target = s.rowid ? "rowid" : `(${keys})`;
        db.run(`DELETE FROM main.${q(s.table)} WHERE ${target} IN (SELECT ${keys} FROM ${SCHEMA}.${q("k_" + s.table)})`);
      }
      for (const s of specs) {
        if (s.table === "feed_state") continue;
        const cols = s.cols.map(q).join(", ");
        const res = s.rowid
          ? db.run(`INSERT INTO main.${q(s.table)} (rowid, ${cols}) SELECT _rid, ${cols} FROM ${SCHEMA}.${q("o_" + s.table)}`)
          : db.run(`INSERT INTO main.${q(s.table)} (${cols}) SELECT ${cols} FROM ${SCHEMA}.${q("o_" + s.table)}`);
        restoredRows += res.changes;
      }
      if (specs.some((s) => s.table === "feed_state")) {
        const set = FEED_STATE_DATA.map((c) => `${q(c)} = o.${q(c)}`).join(", ");
        db.run(
          `UPDATE feed_state SET ${set}, next_due_at = max(coalesce(o.next_due_at, 0), ?) FROM ${SCHEMA}.o_feed_state AS o WHERE feed_state.feed_id = o.feed_id`,
          [now + ROLLBACK_HOLD_MS],
        );
      }
      // full-text rows for the advisories that are back (same text an import writes)
      const adv = db.query<{ summary: string | null; details: string | null }, [string]>("SELECT summary, details FROM advisory WHERE id = ?");
      const pk = db.query<{ p: string | null }, [string]>("SELECT group_concat(ecosystem_full || '/' || name, ' ') AS p FROM affected WHERE advisory_id = ?");
      const al = db.query<{ a: string | null }, [string]>("SELECT group_concat(alias, ' ') AS a FROM alias WHERE advisory_id = ?");
      const ins = db.query("INSERT INTO advisory_fts (rowid, id, summary, details, packages, aliases) VALUES (?, ?, ?, ?, ?, ?)");
      const setFts = db.query("UPDATE adv_search SET fts = ? WHERE id = ?");
      for (const id of ids) {
        const a = adv.get(id);
        if (!a) continue;
        const rowid = ftsRowid(id);
        ins.run(rowid, id, a.summary ?? "", shortenMalDetails(id, a.details) ?? "", pk.get(id)?.p ?? "", al.get(id)?.a ?? "");
        setFts.run(rowid, id);
      }
      setVersion(db, snap.before);
    }).immediate();
  } finally {
    db.run(`DETACH DATABASE ${SCHEMA}`);
  }
  rmSync(snap.file, { force: true });
  db.run("DELETE FROM meta WHERE key = ?", [REG_PREFIX + snap.id]);
  return { snapshot: snap, restoredRows, advisories, durationMs: performance.now() - t0 };
}
