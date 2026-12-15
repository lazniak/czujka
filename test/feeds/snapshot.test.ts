// Undo snapshots of the public data: taken only for batches that changed data, rollback restores the previous
// state exactly (rows, full-text index, feed state), one batch at a time, and never touches private tables.

import { afterEach, beforeEach, expect, test } from "bun:test";
import { appendFileSync, existsSync, mkdirSync, readdirSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { FeedsModule } from "../../src/core/contracts.ts";
import { CzujkaError } from "../../src/core/types.ts";
import { EPSS_URL } from "../../src/feeds/epss.ts";
import { createFeeds } from "../../src/feeds/index.ts";
import { createOutbound } from "../../src/feeds/outbound.ts";
import { ROLLBACK_HOLD_MS } from "../../src/feeds/snapshot.ts";
import { allHosts, hostsFor, OSV_BASE } from "../../src/feeds/sources.ts";
import { GHSA_NPM, MAL, rec } from "./fixtures.ts";
import { buildZip, FakeNet, gz, makeCore } from "./helpers.ts";

let core: ReturnType<typeof makeCore>;
let net: FakeNet;
let feeds: FeedsModule;
const events: Array<{ name: string; payload: unknown }> = [];

function boot(): void {
  feeds = createFeeds(core, { outbound: createOutbound({ db: core.db, hostsFor, allHosts, transport: net.transport }) });
}

beforeEach(() => {
  core = makeCore({}, "czujka.db");
  net = new FakeNet();
  events.length = 0;
  core.bus.onAny((name, payload) => events.push({ name, payload }));
  boot();
});
afterEach(() => {
  feeds.stopScheduler();
  core.cleanup();
});

const snapFiles = () => (existsSync(core.paths.snapshots) ? readdirSync(core.paths.snapshots) : []);
const zipOf = (recs: unknown[]) => buildZip(recs.map((r) => ({ name: `${(r as { id: string }).id}.json`, data: JSON.stringify(r) })));
const NPM = `${OSV_BASE}/npm/all.zip`;
const X = "GHSA-xxxx-yyyy-zzzz";
const Y = "GHSA-yyyy-yyyy-yyyy";

/** Every public row (affected with its rowid: a rollback puts rows back exactly). */
function publicDump(): Record<string, unknown[]> {
  const out: Record<string, unknown[]> = {};
  for (const t of ["advisory", "advisory_feed", "alias", "reference", "advisory_tombstone", "kev", "epss", "eol", "eol_product", "euvd", "cwe"]) {
    out[t] = core.db.query(`SELECT * FROM ${t} ORDER BY 1, 2`).all();
  }
  out.affected = core.db.query("SELECT rowid AS r, * FROM affected ORDER BY rowid").all();
  out.adv_search = core.db.query("SELECT id, fts, sev, published, modified, malicious, source, ecos FROM adv_search ORDER BY id").all();
  out.adv_cve = core.db.query("SELECT cve FROM adv_cve ORDER BY cve").all();
  return out;
}
const fts = (q: string) => core.db.query<{ id: string }, [string]>("SELECT id FROM advisory_fts WHERE advisory_fts MATCH ? ORDER BY id").all(q).map((r) => r.id);
const feedRow = (id: string) => core.db.query<Record<string, unknown>, [string]>("SELECT * FROM feed_state WHERE feed_id = ?").get(id)!;
const privateDump = () => ({
  saved: core.db.query("SELECT * FROM saved_query ORDER BY id").all(),
  setting: core.db.query("SELECT * FROM setting ORDER BY key").all(),
});
async function rejects(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    return e instanceof CzujkaError ? e.code : String(e);
  }
  return "resolved";
}

async function importV1(): Promise<void> {
  net.set(`${OSV_BASE}/npm/modified_id.csv`, { body: `2026-12-02T02:45:03.886119508Z,${MAL.id}\n` });
  net.set(NPM, { body: zipOf([GHSA_NPM, MAL, rec(X)]), etag: '"n1"' });
  const r1 = await feeds.update("osv:npm");
  expect(r1.errorDetail ?? r1.outcome).toBe("updated");
}

test("first import keeps no snapshot; nothing to roll back", async () => {
  await importV1();
  expect(feeds.snapshots().items).toEqual([]);
  expect(await rejects(feeds.rollback({ actor: "cli" }))).toBe("db.no_snapshot");
  expect(snapFiles()).toEqual([]);
});

test("an update that changes nothing leaves no snapshot", async () => {
  await importV1();
  net.set(NPM, { body: zipOf([GHSA_NPM, MAL, rec(X)]), etag: '"n1b"' });
  expect((await feeds.update("osv:npm", { force: true })).outcome).toBe("unchanged");
  expect(feeds.snapshots().items).toEqual([]);
  expect(snapFiles()).toEqual([]);
});

test("rollback restores rows, full-text index and feed state; private tables untouched", async () => {
  await importV1();
  const v1 = publicDump();
  const npm1 = feedRow("osv:npm");
  core.db.run("INSERT INTO saved_query (name, query, created_at) VALUES ('before', '{}', 1)");
  core.db.run("INSERT INTO setting (key, value) VALUES ('ui.lang', '\"pl\"') ON CONFLICT(key) DO UPDATE SET value = excluded.value");

  // v2: lodash GHSA gone (leaves a tombstone), X rewritten, Y new
  net.set(NPM, { body: zipOf([MAL, rec(X, { summary: "zebra crossing", modified: "2026-12-01T00:00:00Z" }), rec(Y)]), etag: '"n2"' });
  const r2 = await feeds.update("osv:npm", { force: true });
  expect(r2.errorDetail ?? r2.outcome).toBe("updated");
  expect(fts("zebra")).toEqual([X]);
  expect(fts("lodash")).toEqual([]);
  expect(core.db.query("SELECT id FROM advisory_tombstone").all()).toEqual([{ id: GHSA_NPM.id }]);

  const snaps = feeds.snapshots();
  expect(snaps.items).toHaveLength(1);
  expect(snaps.items[0]).toMatchObject({ feeds: ["osv:npm"], applicable: true });
  expect(snaps.items[0]!.rows).toBeGreaterThan(0);
  expect(snaps.bytes).toBe(snaps.items[0]!.bytes);
  expect(snaps.dir).toBe(core.paths.snapshots);

  // private data written after the snapshot stays after the rollback
  core.db.run("INSERT INTO saved_query (name, query, created_at) VALUES ('after', '{}', 2)");
  core.db.run("UPDATE setting SET value = '\"en\"' WHERE key = 'ui.lang'");
  const priv = privateDump();

  // feeds switched off by the user stay off after the rollback
  feeds.setEnabled("osv:npm", false, "user");
  const res = await feeds.rollback({ actor: "cli" });
  expect(res).toMatchObject({ feeds: ["osv:npm"], snapshotId: snaps.items[0]!.id });
  expect(res.advisories).toBe(3);

  expect(publicDump()).toEqual(v1);
  expect(fts("lodash")).toEqual([GHSA_NPM.id]);
  expect(fts("zebra")).toEqual([]);
  expect(fts(`"${X}"`)).toEqual([X]);
  expect(fts("CVE")).toEqual([GHSA_NPM.id]);
  core.db.run("INSERT INTO advisory_fts (advisory_fts) VALUES ('integrity-check')");
  expect(privateDump()).toEqual(priv);

  const npm = feedRow("osv:npm");
  expect(npm.sha256).toBe(npm1.sha256);
  expect(npm.etag).toBe(npm1.etag);
  expect(npm.records).toBe(npm1.records);
  expect(npm.enabled).toBe(0);
  expect(npm.enabled_by).toBe("user");
  expect(npm.next_due_at as number).toBeGreaterThanOrEqual(core.clock.now + ROLLBACK_HOLD_MS);

  // consumed: the file is gone, nothing else applies
  expect(feeds.snapshots().items).toEqual([]);
  expect(await rejects(feeds.rollback({ actor: "cli" }))).toBe("db.no_snapshot");
  expect(events.some((e) => e.name === "db.restored")).toBe(true);
  const ev = core.db.query<{ actor: string; data: string }, []>("SELECT actor, data FROM event WHERE code = 'db.rolled_back'").get()!;
  expect(ev.actor).toBe("cli");
  expect(JSON.parse(ev.data).feeds).toEqual(["osv:npm"]);
});

test("two batches: rollback goes back one batch at a time; EPSS comes back as a whole table", async () => {
  await importV1();
  const v1 = publicDump();
  net.set(EPSS_URL, { body: gz("cve,epss,percentile\nCVE-2021-23337,0.10000,0.50000\nCVE-2020-0001,0.20000,0.60000\n"), etag: '"e1"' });
  expect((await feeds.update("epss")).outcome).toBe("updated");
  const e1 = publicDump();
  net.set(EPSS_URL, { body: gz("cve,epss,percentile\nCVE-2021-23337,0.90000,0.99000\nCVE-2022-0002,0.30000,0.70000\n"), etag: '"e2"' });
  expect((await feeds.update("epss")).outcome).toBe("updated");
  expect(core.db.query("SELECT score FROM epss WHERE cve_id = 'CVE-2021-23337'").get()).toEqual({ score: 0.9 });

  const list = feeds.snapshots().items;
  expect(list.map((s) => s.feeds)).toEqual([["epss"], ["epss"]]);
  expect(list.map((s) => s.applicable)).toEqual([true, false]);

  await feeds.rollback({ actor: "panel" });
  expect(publicDump()).toEqual(e1);
  expect(feeds.snapshots().items.map((s) => s.applicable)).toEqual([true]);
  await feeds.rollback({ actor: "panel" });
  expect(publicDump()).toEqual(v1);
  expect(core.db.query("SELECT count(*) AS n FROM epss").get()).toEqual({ n: 0 });
  expect(await rejects(feeds.rollback({ actor: "panel" }))).toBe("db.no_snapshot");
});

test("keeps the newest two; refuses while feeds run; a later unrecorded change does not apply an old snapshot", async () => {
  await importV1();
  for (const [k, tag] of [[1, "a"], [2, "b"], [3, "c"]] as const) {
    net.set(NPM, { body: zipOf([GHSA_NPM, MAL, rec(X, { summary: `version ${tag}`, modified: `2026-12-0${k}T00:00:00Z` })]), etag: `"v${k}"` });
    core.clock.now += 1000;
    const r = await feeds.update("osv:npm", { force: true });
    expect(r.errorDetail ?? r.outcome).toBe("updated");
  }
  expect(feeds.snapshots().items).toHaveLength(2);
  expect(snapFiles().filter((f) => f.endsWith(".db"))).toHaveLength(2);

  // busy: a run is queued or running
  net.set(NPM, { body: zipOf([GHSA_NPM, MAL, rec(X, { summary: "version d", modified: "2026-12-05T00:00:00Z" })]), etag: '"v4"' });
  const running = feeds.update("osv:npm", { force: true });
  expect(await rejects(feeds.rollback({ actor: "cli" }))).toBe("feeds.busy");
  await running;

  // data version moved on without a recorded batch (e.g. a manual edit of the chain): nothing applies
  core.db.run("UPDATE meta SET value = 'elsewhere' WHERE key = 'data.version'");
  expect(feeds.snapshots().items.every((s) => !s.applicable)).toBe(true);
  expect(await rejects(feeds.rollback({ actor: "cli" }))).toBe("db.no_snapshot");
});

test("leftovers of an interrupted batch are removed at start; foreign files are never touched", async () => {
  await importV1();
  const dir = core.paths.snapshots;
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "undo-1765400000000-0a1b2c3d.db.part"), "x");
  writeFileSync(join(dir, "undo-1765400000000-0a1b2c3d.db"), "not sqlite");
  writeFileSync(join(dir, "notes.txt"), "mine");
  feeds.stopScheduler();
  boot();
  expect(existsSync(join(dir, "undo-1765400000000-0a1b2c3d.db.part"))).toBe(false);
  expect(existsSync(join(dir, "undo-1765400000000-0a1b2c3d.db"))).toBe(false);
  expect(existsSync(join(dir, "notes.txt"))).toBe(true);
});

test("V-12: a snapshot file planted in the folder, or a registered one changed, is never listed nor restored", async () => {
  await importV1();
  net.set(NPM, { body: zipOf([MAL, rec(X, { summary: "zebra crossing", modified: "2026-12-01T00:00:00Z" }), rec(Y)]), etag: '"n2"' });
  expect((await feeds.update("osv:npm", { force: true })).outcome).toBe("updated");
  const [real] = snapFiles();
  const dir = core.paths.snapshots;
  // the real file moved to another name (what a planted file is: same data version, not registered by Czujka)
  renameSync(join(dir, real!), join(dir, "undo-1765400000000-deadbeef.db"));
  expect(feeds.snapshots().items.some((i) => i.applicable)).toBe(false);
  expect(await rejects(feeds.rollback({ actor: "cli" }))).toBe("db.no_snapshot");
  // back under its own name, then changed in place: refused too
  renameSync(join(dir, "undo-1765400000000-deadbeef.db"), join(dir, real!));
  expect(feeds.snapshots().items[0]).toMatchObject({ applicable: true });
  appendFileSync(join(dir, real!), Buffer.alloc(4096));
  expect(feeds.snapshots().items.some((i) => i.applicable)).toBe(false);
  expect(await rejects(feeds.rollback({ actor: "cli" }))).toBe("db.no_snapshot");
});
