// Migration 6: the full-text index loses its copy of the text. An existing index is copied in small background
// steps; search keeps working before, during and after the copy, importer writes during the copy win, and
// malicious-package reports are shortened in advisory and in the index.

import { afterEach, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MAL_DETAILS_KEEP, shortenMalDetails } from "../../src/core/advisory-text.ts";
import { type Db, openDb, schemaVersion } from "../../src/core/db.ts";
import { FTS_OLD } from "../../src/core/schema.ts";
import { Queries } from "../../src/engine/match.ts";
import { PublicData } from "../../src/engine/public.ts";
import { SearchIndex } from "../../src/engine/search.ts";
import { ftsRowid } from "../../src/feeds/osv-store.ts";
import { parseOsv } from "../../src/feeds/osv-parse.ts";
import { advId, buildV4Db, MAL_TEMPLATE } from "./fts-fixture.ts";
import { harness, type Harness } from "./helpers.ts";

let dir = "";
let db: Db | null = null;
let h: Harness | null = null;
afterEach(() => {
  db?.close();
  db = null;
  h?.cleanup();
  h = null;
  if (dir) rmSync(dir, { recursive: true, force: true });
  dir = "";
});

const ftsIds = (d: Db, table: string, q: string) => d.query<{ id: string }, [string]>(`SELECT id FROM ${table} WHERE ${table} MATCH ? ORDER BY id`).all(q).map((r) => r.id);

function search(d: Db, s: SearchIndex, q: string): string[] {
  h ??= harness();
  const pd = new PublicData({ db: d, q: new Queries(d), scanner: h.scanner, feeds: h.feeds, now: () => Date.now(), search: s });
  return pd.searchAdvisories({ q, limit: 200 }).items.map((i) => i.id).sort();
}

test("MAL text: template lines go, the first part and a link stay; idempotent; other ids untouched", () => {
  const long = MAL_TEMPLATE("evil-pkg", "413ecdbb54fee57aa1f1805e37061853e3948e7a8144a8492dcc4e825a92e852");
  const s = shortenMalDetails("MAL-2025-1", long)!;
  expect(s).not.toContain("Per source details");
  expect(s).not.toContain("413ecdbb");
  expect(s.startsWith("Source: amazon-inspector\nThis package appears to be part of the tea.xyz")).toBe(true);
  expect(s.endsWith("… https://osv.dev/vulnerability/MAL-2025-1")).toBe(true);
  expect(s.length).toBeLessThanOrEqual(MAL_DETAILS_KEEP + 60);
  expect(shortenMalDetails("MAL-2025-1", s)).toBe(s);
  expect(shortenMalDetails("MAL-2025-2", "short text")).toBe("short text");
  expect(shortenMalDetails("GHSA-aaaa-bbbb-cccc", long)).toBe(long);
  expect(shortenMalDetails("MAL-2025-3", "\n---\n")).toBeNull();
  // the importer applies it
  const p = parseOsv({ id: "MAL-2025-9", modified: "2025-01-01T00:00:00Z", details: long, affected: [{ package: { name: "evil-pkg", ecosystem: "npm" }, versions: ["1.0.0"] }] })!;
  expect(p.advisory.details).toBe(shortenMalDetails("MAL-2025-9", long));
});

test("migration 6 on a fresh database: contentless index at once, nothing to copy", () => {
  db = openDb({ file: ":memory:" });
  expect(schemaVersion(db)).toBeGreaterThanOrEqual(6);
  expect(db.query<{ sql: string }, []>("SELECT sql FROM sqlite_master WHERE name = 'advisory_fts'").get()!.sql).toContain("contentless_unindexed");
  expect(db.query("SELECT name FROM sqlite_master WHERE name = ?").get(FTS_OLD)).toBeNull();
  const s = new SearchIndex(db);
  expect(s.ftsMigrating).toBe(false);
  expect(s.ftsTable).toBe("advisory_fts");
  // the id column stays readable, the text is not stored
  db.run("INSERT INTO advisory_fts (rowid, id, summary, details, packages, aliases) VALUES (5, 'X-1', 'hello', 'world', '', '')");
  expect(db.query("SELECT id, summary FROM advisory_fts WHERE advisory_fts MATCH 'world'").get()).toEqual({ id: "X-1", summary: null });
});

test("migration 6 on a filled database: copy in steps, search works throughout, importer writes win", () => {
  dir = mkdtempSync(join(tmpdir(), "czujka-fts-"));
  const file = join(dir, "czujka.db");
  const N = 3000;
  const { ids, mal } = buildV4Db(file, { advisories: N, legacy: 40 });
  const ghsa = ids.filter((i) => !i.startsWith("MAL-"));
  const legacyGhsa = ids.slice(0, 40).find((i) => !i.startsWith("MAL-"))!;

  db = openDb({ file });
  expect(schemaVersion(db)).toBeGreaterThanOrEqual(6);
  expect(db.query("SELECT name FROM sqlite_master WHERE name = ?").get(FTS_OLD)).not.toBeNull();
  let s = new SearchIndex(db);
  // search helpers first (migration 2 phases), then the copy
  while (!s.ready) s.step();
  expect(s.ftsMigrating).toBe(true);
  expect(s.ftsTable).toBe(FTS_OLD);
  // before the copy: everything is found through the old table
  const teaBefore = search(db, s, "tea.xyz").length;
  expect(teaBefore).toBeGreaterThan(100);
  expect(search(db, s, legacyGhsa)).toEqual([legacyGhsa]);

  // The importer rewrites a record whose old row has an automatic rowid (copied in the first step), before the
  // copy reaches it: the new table gets the importer's row under the hashed rowid, the old row is skipped.
  const legacy2 = ids.slice(0, 40).filter((i) => !i.startsWith("MAL-"))[1]!;
  const rewrite = (id: string, text: string) => {
    db!.run("DELETE FROM advisory_fts WHERE rowid = ?", [ftsRowid(id)]);
    db!.run("UPDATE advisory SET summary = ?, raw_sha256 = 'x' WHERE id = ?", [text, id]);
    db!.run("INSERT INTO advisory_fts (rowid, id, summary, details, packages, aliases) VALUES (?, ?, ?, '', '', '')", [ftsRowid(id), id, text]);
    db!.run("UPDATE adv_search SET fts = ? WHERE id = ?", [ftsRowid(id), id]);
  };
  db.transaction(() => rewrite(legacy2, "wombat ferret"))();
  s.ftsStep();

  // then it rewrites, removes and adds records the copy has not reached yet (highest rowids are copied last)
  const late = [...ghsa].sort((a, b) => (ftsRowid(a) < ftsRowid(b) ? 1 : -1));
  const rewritten = late[0]!;
  const removed = late[1]!;
  const fresh = advId(N + 1, false);
  db.transaction(() => {
    rewrite(rewritten, "zanzibar quokka");
    db!.run("DELETE FROM advisory_fts WHERE rowid = ?", [ftsRowid(removed)]);
    db!.run("DELETE FROM affected WHERE advisory_id = ?", [removed]);
    db!.run("DELETE FROM advisory_feed WHERE advisory_id = ?", [removed]);
    db!.run("DELETE FROM advisory WHERE id = ?", [removed]);
    db!.run("INSERT INTO advisory (id, feed_id, source, summary, details, malicious) VALUES (?, 'osv:npm', 'GHSA', 'brand new okapi', '', 0)", [fresh]);
    db!.run("INSERT INTO advisory_fts (rowid, id, summary, details, packages, aliases) VALUES (?, ?, 'brand new okapi', '', '', '')", [ftsRowid(fresh), fresh]);
    db!.run("UPDATE adv_search SET fts = ? WHERE id = ?", [ftsRowid(fresh), fresh]);
  })();
  // during the copy the old table answers; the removed record is gone from results (no advisory row)
  expect(search(db, s, removed)).toEqual([]);

  let steps = 0;
  while (s.ftsStep()) steps++;
  expect(steps).toBeGreaterThan(1);
  expect(s.ftsMigrating).toBe(false);
  expect(s.ftsTable).toBe("advisory_fts");
  // the old table stays until the next start (a big drop holds the database for seconds)
  expect(db.query("SELECT name FROM sqlite_master WHERE name = ?").get(FTS_OLD)).not.toBeNull();
  expect(db.query<{ value: string }, []>("SELECT value FROM meta WHERE key = 'fts.phase'").get()!.value).toBe("drop");
  expect(new SearchIndex(db).ftsMigrating).toBe(false);
  db.close();
  db = openDb({ file });
  expect(db.query("SELECT name FROM sqlite_master WHERE name = ?").get(FTS_OLD)).toBeNull();
  expect(db.query<{ value: string }, []>("SELECT value FROM meta WHERE key = 'fts.phase'").get()!.value).toBe("");
  s = new SearchIndex(db);
  while (!s.ready) s.step();
  db.run("INSERT INTO advisory_fts (advisory_fts) VALUES ('integrity-check')");

  // one row per advisory, the importer's version of the rewritten one, nothing for the removed one
  expect(db.query<{ n: number }, []>("SELECT count(*) AS n FROM advisory_fts").get()!.n).toBe(N); // N - removed + fresh
  expect(ftsIds(db, "advisory_fts", "zanzibar")).toEqual([rewritten]);
  expect(ftsIds(db, "advisory_fts", "wombat")).toEqual([legacy2]);
  expect(db.query<{ n: number }, [string]>("SELECT count(*) AS n FROM advisory_fts WHERE id = ?").get(legacy2)!.n).toBe(1);
  expect(db.query<{ n: number }, [string]>("SELECT count(*) AS n FROM advisory_fts WHERE id = ?").get(rewritten)!.n).toBe(1);
  expect(ftsIds(db, "advisory_fts", "okapi")).toEqual([fresh]);
  expect(search(db, s, "zanzibar")).toEqual([rewritten]);
  expect(search(db, s, removed)).toEqual([]);
  // records with an old automatic rowid are still found through the mapping
  expect(search(db, s, legacyGhsa)).toEqual([legacyGhsa]);
  const g = ghsa[5]!;
  const words = db.query<{ details: string }, [string]>("SELECT details FROM advisory WHERE id = ?").get(g)!.details.split(" ").slice(3, 9).join(" ");
  expect(search(db, s, `"${words}"`)).toContain(g);

  // malicious reports shortened in advisory and in the index; the template text is no longer searchable
  const m = mal.find((x) => db!.query<{ details: string }, [string]>("SELECT details FROM advisory WHERE id = ?").get(x)!.details.includes("tea.xyz"))!;
  const d = db.query<{ details: string }, [string]>("SELECT details FROM advisory WHERE id = ?").get(m)!.details;
  expect(d.startsWith("Source: amazon-inspector")).toBe(true);
  expect(d.endsWith(`https://osv.dev/vulnerability/${m}`)).toBe(true);
  expect(db.query<{ n: number }, []>("SELECT count(*) AS n FROM advisory WHERE details LIKE '%Per source details%'").get()!.n).toBe(0);
  expect(ftsIds(db, "advisory_fts", '"Per source details"')).toEqual([]);
  expect(search(db, s, "tea.xyz").length).toBeGreaterThan(100);
  expect(search(db, s, m)).toEqual([m]);
  // adv_search follows (the triggers ran for the shortened rows)
  expect(db.query<{ n: number }, []>("SELECT count(*) AS n FROM adv_search").get()!.n).toBe(N);
});
