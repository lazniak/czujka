// Database access. bun:sqlite, WAL, one writer process (the daemon). The CLI opens read-only when the daemon runs.

import { Database } from "bun:sqlite";
import { dirname } from "node:path";
import { mkdirSync } from "node:fs";
import { finishFtsMigration, MIGRATIONS } from "./schema.ts";
import type { EventKind, EventRow } from "./types.ts";

export type Db = Database;

export interface OpenOptions {
  readonly?: boolean;
  /** ":memory:" for tests. */
  file: string;
}

export function openDb(opts: OpenOptions): Db {
  if (opts.file !== ":memory:") mkdirSync(dirname(opts.file), { recursive: true });
  const db = new Database(opts.file, opts.readonly ? { readonly: true } : { create: true, readwrite: true });
  db.run("PRAGMA foreign_keys = ON");
  db.run("PRAGMA busy_timeout = 5000");
  if (!opts.readonly) {
    db.run("PRAGMA journal_mode = WAL");
    db.run("PRAGMA synchronous = NORMAL");
    db.run("PRAGMA temp_store = MEMORY");
    db.run("PRAGMA cache_size = -65536"); // 64 MB
    migrate(db);
    finishFtsMigration(db);
  }
  return db;
}

export function schemaVersion(db: Db): number {
  const row = db.query<{ user_version: number }, []>("PRAGMA user_version").get();
  return row?.user_version ?? 0;
}

export function migrate(db: Db): void {
  const current = schemaVersion(db);
  for (const m of MIGRATIONS) {
    if (m.version <= current) continue;
    db.transaction(() => {
      if (m.sql) db.run(m.sql);
      m.run?.(db);
      db.run(`PRAGMA user_version = ${m.version}`);
    })();
  }
}

/** Runs fn in one transaction (IMMEDIATE, so a long feed import does not die on a lock upgrade). */
export function tx<T>(db: Db, fn: () => T): T {
  return db.transaction(fn).immediate();
}

// ---------------------------------------------------------------- settings

export function getSetting<T>(db: Db, key: string, fallback: T): T {
  const row = db.query<{ value: string }, [string]>("SELECT value FROM setting WHERE key = ?").get(key);
  if (!row) return fallback;
  try {
    return JSON.parse(row.value) as T;
  } catch {
    return fallback;
  }
}

export function setSetting(db: Db, key: string, value: unknown): void {
  db.run("INSERT INTO setting (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", [key, JSON.stringify(value)]);
}

// ---------------------------------------------------------------- audit log

/**
 * Appends to the audit log and returns the row id. data must hold codes and small values only: no secrets, no file contents.
 * opts.ts: pass core.now() for an event that code later counts inside a time window measured with core.now()
 * (the agent acceptance quota), so both sides use one clock.
 */
export function logEvent(
  db: Db,
  kind: EventKind,
  code: string,
  data: Record<string, unknown> = {},
  opts: { level?: EventRow["level"]; actor?: string; ts?: number } = {},
): number {
  const r = db.run("INSERT INTO event (ts, kind, level, actor, code, data) VALUES (?, ?, ?, ?, ?, ?)", [
    opts.ts ?? Date.now(),
    kind,
    opts.level ?? "info",
    opts.actor ?? "daemon",
    code,
    JSON.stringify(data),
  ]);
  return Number(r.lastInsertRowid);
}

/** Replaces the data of one audit row (U-25: one counting row per client and minute instead of one row per call). */
export function updateEventData(db: Db, id: number, data: Record<string, unknown>): void {
  db.run("UPDATE event SET data = ? WHERE id = ?", [JSON.stringify(data), id]);
}

/** Kinds kept long: what people and agents changed, and what the daemon refused (U-25). */
export const DURABLE_EVENT_KINDS: readonly EventKind[] = ["admin", "security"];
const ALL_EVENT_KINDS: readonly EventKind[] = ["outbound", "mcp", "scan", "feed", "security", "notify", "selfcheck", "admin"];

/** Retention per bucket: rows and days. */
export const EVENT_RETENTION = { rows: 50_000, days: 90, durableRows: 50_000, durableDays: 400 } as const;

/**
 * U-25: keeps the audit log bounded per bucket, so a flood in one bucket never pushes rows out of another. A bucket is
 * one kind; admin and security are split further by author (an agent "mcp:*", a refused HTTP request "http" (V-14),
 * or anyone else) and level (info, or warn/error). Every bucket keeps at most `rows` rows and `days` days (admin and security: durableRows, durableDays).
 * The old single limit for all kinds (maxRows) is not used any more; the parameters stay for callers.
 */
export function pruneEvents(db: Db, _maxRows = EVENT_RETENTION.rows, maxAgeDays: number = EVENT_RETENTION.days): void {
  const now = Date.now();
  for (const kind of ALL_EVENT_KINDS) {
    const durable = DURABLE_EVENT_KINDS.includes(kind);
    const days = durable ? EVENT_RETENTION.durableDays : maxAgeDays;
    const rows = durable ? EVENT_RETENTION.durableRows : EVENT_RETENTION.rows;
    db.run("DELETE FROM event WHERE kind = ? AND ts < ?", [kind, now - days * 86_400_000]);
    const buckets: Array<{ where: string; args: string[] }> = durable
      ? [
          { where: "actor LIKE 'mcp:%' AND level = 'info'", args: [] },
          { where: "actor LIKE 'mcp:%' AND level != 'info'", args: [] },
          // V-14: requests the HTTP layer refused (any local process can send them) have a bucket of their own
          { where: "actor = 'http'", args: [] },
          { where: "actor NOT LIKE 'mcp:%' AND actor != 'http' AND level = 'info'", args: [] },
          { where: "actor NOT LIKE 'mcp:%' AND actor != 'http' AND level != 'info'", args: [] },
        ]
      : [{ where: "1 = 1", args: [] }];
    for (const b of buckets) {
      // the id of the newest row past the limit in this bucket; everything at or below it in the bucket goes
      // (index event_kind_ts serves the order; no new index, no rewrite of a large table)
      const cut = db.query<{ id: number; ts: number }, Array<string | number>>(`SELECT id, ts FROM event WHERE kind = ? AND ${b.where} ORDER BY ts DESC, id DESC LIMIT 1 OFFSET ?`).get(kind, ...b.args, rows);
      if (cut) db.run(`DELETE FROM event WHERE kind = ? AND ${b.where} AND (ts < ? OR (ts = ? AND id <= ?))`, [kind, ...b.args, cut.ts, cut.ts, cut.id]);
    }
  }
}

export function parseJson<T>(text: string | null | undefined, fallback: T): T {
  if (!text) return fallback;
  try {
    return JSON.parse(text) as T;
  } catch {
    return fallback;
  }
}
