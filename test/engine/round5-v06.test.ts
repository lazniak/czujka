// V-06 (fifth review): a malicious-package record withdrawn, removed or changed by its source closed the open finding
// without any notification, and an emptied range or a renamed package was logged as "version.changed" although the
// project had not changed. Now the reason is right and every such closure of a malicious finding raises an alert.

import { afterEach, describe, expect, test } from "bun:test";
import { AdvisoryStore } from "../../src/feeds/osv-store.ts";
import { addAdvisory, comp, DAY, harness, range, type Harness } from "./helpers.ts";

let h: Harness;
afterEach(() => h?.cleanup());

const MAL = "MAL-2026-1";

async function scanned(components = [comp("event-stream", "3.3.6"), comp("lodash", "4.17.21")]) {
  h.scanner.result = { ...h.scanner.result, components, files: ["package-lock.json"] };
  const p = h.engine.registerProject({ path: h.mkProjectDir(), exposure: "internal" }, "cli");
  await h.engine.scanProject(p.id, "cli");
  const f = h.engine.listFindings({ projectId: p.id }).items.find((x) => x.refId === MAL)!;
  expect(f).toMatchObject({ kind: "malicious", status: "open" });
  return { p, f };
}
const alerts = () => h.engine.listNotifications({ limit: 50 }).filter((n) => n.code === "finding.malicious_closed");
const securityEvents = () => h.engine.listEvents({ kind: "security", limit: 50 }).filter((e) => e.code === "finding.malicious_closed");

describe("V-06: a malicious finding closed by its source is never closed in silence", () => {
  test("the record loses its range: reason advisory.changed (not version.changed), an alert and a security event", async () => {
    h = harness();
    addAdvisory(h.db, { id: MAL, name: "event-stream", ranges: range("0"), malicious: true, severity: "critical" });
    const { p, f } = await scanned();
    h.db.run("UPDATE affected SET ranges = '[]', versions = '[]' WHERE advisory_id = ?", [MAL]);
    await h.engine.scanProject(p.id, "cli");
    expect(h.engine.getFinding(f.id)).toMatchObject({ status: "fixed", fixReason: "advisory.changed" });
    const a = alerts();
    expect(a).toHaveLength(1);
    expect(a[0]).toMatchObject({ level: "alert", projectId: p.id, findingId: f.id });
    expect(a[0]!.params).toMatchObject({ refId: MAL, package: "event-stream", reason: "advisory.changed" });
    expect(securityEvents()).toHaveLength(1);
  });

  test("the record names another package: advisory.changed and an alert", async () => {
    h = harness();
    addAdvisory(h.db, { id: MAL, name: "event-stream", ranges: range("0"), malicious: true, severity: "critical" });
    const { p, f } = await scanned();
    h.db.run("UPDATE affected SET name = 'event-stream2' WHERE advisory_id = ?", [MAL]);
    await h.engine.scanProject(p.id, "cli");
    expect(h.engine.getFinding(f.id)).toMatchObject({ status: "fixed", fixReason: "advisory.changed" });
    expect(alerts()).toHaveLength(1);
  });

  test("the record vanishes from its source (rematch after a feed update): advisory.withdrawn and an alert", async () => {
    h = harness();
    addAdvisory(h.db, { id: MAL, name: "event-stream", ranges: range("0"), malicious: true, severity: "critical" });
    const { f } = await scanned();
    new AdvisoryStore(h.db, () => h.clock.now + DAY).remove(MAL);
    h.engine.rematch(undefined, [MAL]);
    expect(h.engine.getFinding(f.id)).toMatchObject({ status: "fixed", fixReason: "advisory.withdrawn" });
    expect(alerts()).toHaveLength(1);
    expect(alerts()[0]!.params).toMatchObject({ reason: "advisory.withdrawn" });
  });

  test("the project removes or upgrades the package: the ordinary reason and no alert", async () => {
    h = harness();
    addAdvisory(h.db, { id: MAL, name: "event-stream", ranges: range("0", "3.3.7"), malicious: true, severity: "critical" });
    const { p, f } = await scanned();
    h.scanner.result = { ...h.scanner.result, components: [comp("event-stream", "3.3.7"), comp("lodash", "4.17.21")] };
    await h.engine.scanProject(p.id, "cli");
    expect(h.engine.getFinding(f.id)).toMatchObject({ status: "fixed", fixReason: "version.changed" });
    expect(alerts()).toHaveLength(0);
  });
});
