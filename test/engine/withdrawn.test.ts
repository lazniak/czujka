// "Withdrawn by source" (schema 5): findings whose advisories were withdrawn or vanished from their source are
// closed with fix_reason "advisory.withdrawn" and the date, visible in REST/MCP output; the advisory coming back
// reopens them. The tombstone also names the packages, so a narrowed re-match after a removal reaches them.

import { afterEach, describe, expect, test } from "bun:test";
import { AdvisoryStore } from "../../src/feeds/osv-store.ts";
import { parseOsv } from "../../src/feeds/osv-parse.ts";
import { findingLine, findingView } from "../../src/mcp/views.ts";
import { addAdvisory, comp, DAY, harness, range, seedLodash, type Harness } from "./helpers.ts";

let h: Harness;
afterEach(() => h?.cleanup());

const LODASH = "GHSA-35jh-r3h4-6jhm";

async function scanned(components = [comp("lodash", "4.17.20")]) {
  h.scanner.result = { ...h.scanner.result, components, files: ["package-lock.json"] };
  const p = h.engine.registerProject({ path: h.mkProjectDir(), exposure: "internal" }, "cli");
  await h.engine.scanProject(p.id, "cli");
  const f = h.engine.listFindings({ projectId: p.id }).items[0]!;
  expect(f).toMatchObject({ refId: LODASH, status: "open", fixReason: null, withdrawnAt: null });
  return { p, f };
}

const fixedEvents = () =>
  h.db
    .query<{ data: string }, []>("SELECT data FROM event WHERE code = 'finding.fixed' ORDER BY id")
    .all()
    .map((r) => JSON.parse(r.data) as { reasons: Record<string, number>; findings: Array<{ reason: string }> });

describe("withdrawn by source", () => {
  test("vanished advisory: tombstone, narrowed re-match closes the finding as advisory.withdrawn; it reopens when the advisory returns", async () => {
    h = harness();
    seedLodash(h.db);
    const { p, f } = await scanned();
    const store = new AdvisoryStore(h.db, () => h.clock.now + DAY);
    store.remove(LODASH);
    const tomb = h.db.query<{ source: string; vanished_at: number; summary: string; packages: string; aliases: string }, [string]>("SELECT * FROM advisory_tombstone WHERE id = ?").get(LODASH)!;
    expect(tomb).toMatchObject({ source: "GHSA", vanished_at: h.clock.now + DAY, summary: "Command Injection in lodash" });
    expect(JSON.parse(tomb.packages)).toEqual([{ ecosystem: "npm", name: "lodash" }]);
    expect(JSON.parse(tomb.aliases)).toEqual(["CVE-2021-23337"]);

    // the feed update names only the vanished id: the narrowed re-match must still reach lodash (it has no
    // affected rows any more; before schema 5 its finding stayed open)
    const r = h.engine.rematch(undefined, [LODASH]);
    expect(r.fixedFindings).toBe(1);
    const closed = h.engine.getFinding(f.id);
    expect(closed).toMatchObject({ status: "fixed", fixReason: "advisory.withdrawn", withdrawnAt: h.clock.now + DAY });
    expect(fixedEvents().at(-1)!.reasons).toEqual({ "advisory.withdrawn": 1 });
    // REST filter and MCP view
    const page = h.engine.listFindings({ projectId: p.id, status: ["fixed"], fixReason: ["advisory.withdrawn"] });
    expect(page.items.map((x) => x.id)).toEqual([f.id]);
    expect(h.engine.listFindings({ projectId: p.id, status: ["fixed"], fixReason: ["version.changed"] }).total).toBe(0);
    const v = findingView(closed, new Map(), h.clock.now, 500);
    expect(v).toMatchObject({ status: "fixed", fixReason: "advisory.withdrawn", withdrawnAt: "2026-12-03" });
    expect(findingLine(v)).toContain("fixed: withdrawn by source 2026-12-03");
    // statistics do not count it as a fix
    expect(h.engine.stats().local.fixedLast30d).toBe(0);
    // the gate opens: nothing is open
    expect(h.engine.getProject(p.id).open.P3).toBe(0);

    // the source publishes it again: the import drops the tombstone, the next match reopens the finding
    store.upsert("osv:npm", parseOsv({ id: LODASH, modified: "2026-12-04T00:00:00Z", summary: "Command Injection in lodash", aliases: ["CVE-2021-23337"], affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }] })!, "sha");
    expect(h.db.query("SELECT 1 FROM advisory_tombstone WHERE id = ?").get(LODASH)).toBeNull();
    h.engine.rematch(undefined, [LODASH]);
    expect(h.engine.getFinding(f.id)).toMatchObject({ status: "open", fixReason: null, withdrawnAt: null });
  });

  test("withdrawn in the record (OSV withdrawn): closed as advisory.withdrawn with the source's date", async () => {
    h = harness();
    seedLodash(h.db);
    const { f } = await scanned();
    const at = h.clock.now - 2 * DAY;
    h.db.run("UPDATE advisory SET withdrawn = ? WHERE id = ?", [at, LODASH]);
    h.engine.rematch();
    expect(h.engine.getFinding(f.id)).toMatchObject({ status: "fixed", fixReason: "advisory.withdrawn", withdrawnAt: at });
  });

  test("a scan keeps the project's reason: an upgraded component is version.changed even if the advisory is gone", async () => {
    h = harness();
    seedLodash(h.db);
    const { p, f } = await scanned();
    new AdvisoryStore(h.db).remove(LODASH);
    h.scanner.result.components = [comp("lodash", "4.17.21")];
    await h.engine.scanProject(p.id, "cli");
    expect(h.engine.getFinding(f.id)).toMatchObject({ status: "fixed", fixReason: "version.changed", withdrawnAt: null });
  });

  test("a scan of an unchanged project after the removal closes as advisory.withdrawn", async () => {
    h = harness();
    seedLodash(h.db);
    const { p, f } = await scanned();
    new AdvisoryStore(h.db).remove(LODASH);
    await h.engine.scanProject(p.id, "cli");
    expect(h.engine.getFinding(f.id)).toMatchObject({ status: "fixed", fixReason: "advisory.withdrawn" });
  });

  test("a group is withdrawn only when every advisory of it is", async () => {
    h = harness();
    addAdvisory(h.db, { id: "GHSA-wwww-1111-wwww", name: "pair", ranges: range("0", "2.0.0"), severity: "high", aliases: ["CVE-2026-30001"] });
    addAdvisory(h.db, { id: "PYSEC-2026-30001", name: "pair", ranges: range("0", "2.0.0"), severity: "high", aliases: ["CVE-2026-30001"] });
    const { f } = await (async () => {
      h.scanner.result = { ...h.scanner.result, components: [comp("pair", "1.0.0")], files: ["package-lock.json"] };
      const p = h.engine.registerProject({ path: h.mkProjectDir(), exposure: "internal" }, "cli");
      await h.engine.scanProject(p.id, "cli");
      return { f: h.engine.listFindings({ projectId: p.id }).items[0]! };
    })();
    expect(f.evidence.advisories).toEqual(["GHSA-wwww-1111-wwww", "PYSEC-2026-30001"]);
    const store = new AdvisoryStore(h.db);
    store.remove("GHSA-wwww-1111-wwww");
    h.engine.rematch(undefined, ["GHSA-wwww-1111-wwww"]);
    // the other record still matches: open (same finding, key reused through the shared CVE)
    expect(h.engine.getFinding(f.id).status).toBe("open");
    store.remove("PYSEC-2026-30001");
    h.engine.rematch(undefined, ["PYSEC-2026-30001"]);
    // the finding now names only PYSEC (refreshed by the previous match); it vanished too
    expect(h.engine.getFinding(f.id)).toMatchObject({ status: "fixed", fixReason: "advisory.withdrawn" });
  });

  test("other closures record their reason; tombstones are pruned by age", async () => {
    h = harness();
    seedLodash(h.db);
    const { p, f } = await scanned();
    h.scanner.result.components = [comp("lodash", "4.17.21")];
    await h.engine.scanProject(p.id, "cli");
    expect(h.engine.getFinding(f.id)).toMatchObject({ status: "fixed", fixReason: "version.changed" });
    // an old tombstone goes on the next removal
    h.db.run("INSERT INTO advisory_tombstone (id, source, vanished_at) VALUES ('GHSA-old', 'GHSA', 1)");
    new AdvisoryStore(h.db).remove(LODASH);
    expect(h.db.query("SELECT id FROM advisory_tombstone ORDER BY id").all()).toEqual([{ id: LODASH }]);
  });
});
