import { afterEach, describe, expect, test } from "bun:test";
import { utimesSync } from "node:fs";
import { join } from "node:path";
import { CzujkaError } from "../../src/core/types.ts";
import { addAdvisory, addKev, comp, DAY, harness, range, seedLodash, type Harness } from "./helpers.ts";

let h: Harness;
afterEach(() => h?.cleanup());

const errCode = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    if (e instanceof CzujkaError) return e.code;
    throw e;
  }
  return "no-error";
};

/** Project with lodash (P3) and a KEV-listed package (P1). */
async function setup(guidelines = {}) {
  seedLodash(h.db);
  addAdvisory(h.db, { id: "GHSA-kevx-kevx-kevx", name: "badlib", ranges: range("0", "2.0.0"), severity: "medium", aliases: ["CVE-2026-7777"] });
  addKev(h.db, "CVE-2026-7777");
  h.scanner.result = { ...h.scanner.result, components: [comp("lodash", "4.17.20"), comp("badlib", "1.0.0")] };
  const p = h.engine.registerProject({ path: h.mkProjectDir(), guidelines }, "cli");
  await h.engine.scanProject(p.id, "cli");
  const items = h.engine.listFindings({ projectId: p.id }).items;
  return { p, lodash: items.find((f) => f.refId.startsWith("GHSA-35jh"))!, kev: items.find((f) => f.refId === "GHSA-kevx-kevx-kevx")! };
}

describe("finding status", () => {
  test("acknowledge keeps the finding unresolved; ignore needs reason and date; fixed is reserved for scans", async () => {
    h = harness();
    const { p, kev } = await setup();
    expect(h.engine.getProject(p.id).blocked).toBe(true);

    const ack = h.engine.setFindingStatus(kev.id, "acknowledged", {}, "mcp:codex");
    expect(ack.status).toBe("acknowledged");
    expect(h.engine.getProject(p.id).blocked).toBe(true);
    expect(h.engine.listEvents({ kind: "admin" })[0]).toMatchObject({ code: "finding.status_changed", actor: "mcp:codex", data: { from: "open", to: "acknowledged" } });

    expect(errCode(() => h.engine.setFindingStatus(kev.id, "ignored", { until: "2027-01-01" }, "cli"))).toBe("ignore.reason_required");
    expect(errCode(() => h.engine.setFindingStatus(kev.id, "ignored", { reason: "not used" }, "cli"))).toBe("ignore.until_required");
    expect(errCode(() => h.engine.setFindingStatus(kev.id, "ignored", { reason: "x", until: "2028-01-01" }, "cli"))).toBe("ignore.until_too_far");
    expect(errCode(() => h.engine.setFindingStatus(kev.id, "fixed", {}, "mcp:codex"))).toBe("finding.fixed_by_scan_only");
    expect(errCode(() => h.engine.setFindingStatus(999_999, "open", {}, "cli"))).toBe("finding.not_found");

    const ign = h.engine.setFindingStatus(kev.id, "ignored", { reason: "code path unused", until: "2026-12-20" }, "panel");
    expect(ign).toMatchObject({ status: "ignored", statusReason: "code path unused", statusUntil: "2026-12-20" });
    expect(h.engine.getProject(p.id).blocked).toBe(false);

    // a rescan keeps the user's decision
    await h.engine.scanProject(p.id, "cli");
    expect(h.engine.getFinding(kev.id).status).toBe("ignored");

    // after the date it is open again (checked on rematch)
    h.clock.now = Date.parse("2026-12-21T09:00:00Z");
    h.engine.rematch(p.id);
    expect(h.engine.getFinding(kev.id)).toMatchObject({ status: "open", statusReason: null, statusUntil: null });
    expect(h.engine.getProject(p.id).blocked).toBe(true);
  });

  test("only a scan sets fixed; a fixed finding cannot be re-statused, and comes back as new when seen again", async () => {
    h = harness();
    const { p, lodash } = await setup();
    h.scanner.result.components = [comp("badlib", "1.0.0")];
    await h.engine.scanProject(p.id, "cli");
    expect(h.engine.getFinding(lodash.id).status).toBe("fixed");
    expect(errCode(() => h.engine.setFindingStatus(lodash.id, "open", {}, "cli"))).toBe("finding.already_fixed");
    h.clock.now += 5 * DAY;
    h.scanner.result.components = [comp("badlib", "1.0.0"), comp("lodash", "4.17.20")];
    const s = await h.engine.scanProject(p.id, "cli");
    expect(s.newFindings).toBe(1);
    expect(h.engine.getFinding(lodash.id)).toMatchObject({ status: "open", resolvedAt: null, firstSeen: h.clock.now });
  });
});

describe("accepted risks from guidelines", () => {
  test("rule applies on match, can be scoped to a package, expires and leaves the guidelines", async () => {
    h = harness();
    const { p, kev, lodash } = await setup();
    h.engine.addIgnore(p.id, { id: "cve-2026-7777", reason: "WAF rule in place", until: "2026-12-10" }, "panel");
    const k = h.engine.getFinding(kev.id);
    expect(k).toMatchObject({ status: "ignored", statusReason: "WAF rule in place", statusUntil: "2026-12-10" });
    expect(k.evidence.ignoredBy).toBe("guidelines");
    expect(h.engine.getProject(p.id).blocked).toBe(false);

    // package scope that does not match: no effect
    h.engine.addIgnore(p.id, { id: "CVE-2021-23337", package: "npm/other", reason: "x", until: "2027-01-01" }, "panel");
    expect(h.engine.getFinding(lodash.id).status).toBe("open");
    h.engine.addIgnore(p.id, { id: "CVE-2021-23337", package: "npm/LODASH", reason: "x", until: "2027-01-01" }, "panel");
    expect(h.engine.getFinding(lodash.id).status).toBe("ignored");

    // removing the rule reopens
    const g = h.engine.getProject(p.id).project.guidelines;
    h.engine.setGuidelines(p.id, { ...g, ignores: (g.ignores ?? []).filter((r) => r.id !== "CVE-2021-23337") }, "panel");
    expect(h.engine.getFinding(lodash.id).status).toBe("open");

    // expiry through the hourly job
    h.clock.now = Date.parse("2026-12-11T09:00:00Z");
    h.internal().hourly();
    expect(h.engine.getFinding(kev.id).status).toBe("open");
    expect(h.engine.getProject(p.id).project.guidelines.ignores?.map((r) => r.id)).toEqual([]);
    expect(h.engine.listEvents({ kind: "admin" }).some((e) => e.code === "guidelines.ignore_expired" && e.actor === "daemon")).toBe(true);
  });
});

describe("commit gate", () => {
  test("blockAt default P1, configurable, never", async () => {
    h = harness();
    const { p } = await setup();
    expect(h.engine.getProject(p.id).blocked).toBe(true);
    h.engine.setGuidelines(p.id, { blockAt: "never" }, "cli");
    expect(h.engine.getProject(p.id).blocked).toBe(false);
    h.engine.setGuidelines(p.id, { blockAt: "P3", ignores: [{ id: "CVE-2026-7777", reason: "r", until: "2027-01-01", createdAt: 0, createdBy: "x" }] }, "cli");
    expect(h.engine.getProject(p.id)).toMatchObject({ blocked: true, open: { P1: 0, P3: 1 } });
    h.engine.setGuidelines(p.id, { blockAt: "P2", ignores: [{ id: "CVE-2026-7777", reason: "r", until: "2027-01-01", createdAt: 0, createdBy: "x" }] }, "cli");
    expect(h.engine.getProject(p.id).blocked).toBe(false);
  });

  test("exposure change recomputes priorities without a scan", async () => {
    h = harness();
    const { p, lodash } = await setup();
    h.engine.updateProject(p.id, { exposure: "internet" }, "panel");
    expect(h.engine.getFinding(lodash.id).priority).toBe("P2");
    h.engine.updateProject(p.id, { exposure: "local" }, "panel");
    expect(h.engine.getFinding(lodash.id).priority).toBe("P4");
  });
});

describe("notifications", () => {
  test("first scan: one summary per class; later: one per finding; never twice", async () => {
    h = harness({ "notify.minPriority": "P1" });
    addAdvisory(h.db, { id: "MAL-1", name: "m1", versions: ["1.0.0"], malicious: true });
    addAdvisory(h.db, { id: "MAL-2", name: "m2", versions: ["1.0.0"], malicious: true });
    addAdvisory(h.db, { id: "GHSA-crit-crit-crit", name: "c1", ranges: range("0", "2.0.0"), severity: "critical" });
    h.scanner.result.components = [comp("m1", "1.0.0"), comp("m2", "1.0.0"), comp("c1", "1.0.0")];
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    const seen: string[] = [];
    h.bus.on("notification", (n) => seen.push(`${n.code}:${n.params.count ?? n.findingId}`));
    await h.engine.scanProject(p.id, "cli");
    const unread = h.engine.listNotifications({ unread: true });
    expect(unread.map((n) => n.code).sort()).toEqual(["finding.new_p1", "finding.new_p2", "scan.blocked"]);
    expect(unread.find((n) => n.code === "finding.new_p1")?.params).toMatchObject({ count: 2, summary: "first_scan" });
    expect(seen.filter((s) => s.startsWith("finding.new"))).toEqual(["finding.new_p1:2", "finding.new_p2:1"]);
    // OS notifications respect notify.minPriority (P1 here): P1 summary and the gate, not P2
    expect(h.platform.sent.map((n) => n.code).sort()).toEqual(["finding.new_p1", "scan.blocked"]);

    addAdvisory(h.db, { id: "MAL-3", name: "m3", versions: ["1.0.0"], malicious: true });
    h.scanner.result.components.push(comp("m3", "1.0.0"));
    await h.engine.scanProject(p.id, "cli");
    await h.engine.scanProject(p.id, "cli");
    h.engine.rematch();
    const single = h.engine.listNotifications().filter((n) => n.code === "finding.new_p1" && n.findingId !== null && n.readAt === null);
    expect(single).toHaveLength(1);
    expect(single[0]!.params).toMatchObject({ refId: "MAL-3", package: "m3", version: "1.0.0", projectName: "app" });

    h.engine.markNotificationsRead([single[0]!.id]);
    expect(h.engine.listNotifications({ unread: true }).some((n) => n.id === single[0]!.id)).toBe(false);
    h.engine.markNotificationsRead();
    expect(h.engine.overview().unreadNotifications).toBe(0);
  });

  test("notify.os off: nothing goes to the OS", async () => {
    h = harness({ "notify.os": false });
    addAdvisory(h.db, { id: "MAL-1", name: "m1", versions: ["1.0.0"], malicious: true });
    h.scanner.result.components = [comp("m1", "1.0.0")];
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    await h.engine.scanProject(p.id, "cli");
    expect(h.engine.listNotifications().length).toBeGreaterThan(0);
    expect(h.platform.sent).toHaveLength(0);
  });

  test("overdue reminder once per finding; self-check failure notifies once a day", async () => {
    h = harness();
    const { kev } = await setup();
    h.engine.start();
    h.clock.now += 4 * DAY;
    h.internal().hourly();
    h.internal().hourly();
    const od = h.engine.listNotifications().filter((n) => n.code === "finding.overdue");
    expect(od).toHaveLength(1);
    expect(od[0]!.findingId).toBe(kev.id);
    expect(h.engine.listFindings({ overdue: true }).items.map((f) => f.id)).toEqual([kev.id]);

    const rep = { status: "fail" as const, at: h.clock.now, version: "0.0.1a", items: [{ id: "canary.lodash", status: "fail" as const, data: {}, durationMs: 1 }] };
    h.bus.emit("selfcheck.finished", rep);
    h.bus.emit("selfcheck.finished", rep);
    expect(h.engine.listNotifications().filter((n) => n.code === "selfcheck.failed")).toHaveLength(1);
  });
});

test("watch: a changed lockfile triggers a rescan", async () => {
  h = harness({ "scan.watchMinutes": 0.0001 });
  h.clock.now = Date.now() + 60_000; // scan time later than the file's mtime
  h.scanner.result = { ...h.scanner.result, components: [comp("a", "1.0.0")], files: ["package-lock.json"] };
  const dir = h.mkProjectDir("watched");
  const p = h.engine.registerProject({ path: dir }, "cli");
  await h.engine.scanProject(p.id, "cli");
  await new Promise((r) => setTimeout(r, 20));
  h.internal().watchTick();
  expect(h.scanner.scans).toBe(1);
  const future = new Date(h.clock.now + 30_000);
  utimesSync(join(dir, "package-lock.json"), future, future);
  await new Promise((r) => setTimeout(r, 20));
  h.internal().watchTick();
  await h.engine.scanProject(p.id, "cli"); // joins the running watch scan
  expect(h.scanner.scans).toBe(2);
});
