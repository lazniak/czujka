// Database integrity check, usable in process (small and in-memory databases) and from the hidden CLI command
// `czujka internal dbcheck <db> [--quick]` (the self-check runs that in its own process for real databases).

import { Database } from "bun:sqlite";

export interface DbCheckResult {
  ok: boolean;
  mode: "full" | "quick";
  /** First lines of integrity_check / quick_check when not "ok". */
  integrity: string[];
  foreignKeyErrors: number;
  ms: number;
  /** Set when the database could not be opened or read. */
  error?: string;
}

/** Runs the check on an open connection. */
export function checkDb(db: Database, quick: boolean): DbCheckResult {
  const t0 = performance.now();
  const pragma = quick ? "quick_check" : "integrity_check";
  const ic = db.query<Record<string, string>, []>(`PRAGMA ${pragma}`).all().map((r) => String(Object.values(r)[0]));
  const fk = db.query<Record<string, unknown>, []>("PRAGMA foreign_key_check").all().length;
  const okIc = ic.length === 1 && ic[0] === "ok";
  return { ok: okIc && fk === 0, mode: quick ? "quick" : "full", integrity: okIc ? [] : ic.slice(0, 5), foreignKeyErrors: fk, ms: Math.round(performance.now() - t0) };
}

/** Opens the file read-only and checks it. Never throws. */
export function runDbCheck(file: string, quick: boolean): DbCheckResult {
  let db: Database | null = null;
  try {
    db = new Database(file, { readonly: true });
    db.run("PRAGMA busy_timeout = 10000");
    return checkDb(db, quick);
  } catch (e) {
    return { ok: false, mode: quick ? "quick" : "full", integrity: [], foreignKeyErrors: 0, ms: 0, error: String((e as Error)?.message ?? e).slice(0, 200) };
  } finally {
    try {
      db?.close();
    } catch {
      // already closed
    }
  }
}
