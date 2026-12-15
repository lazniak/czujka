// Fifth review (docs/research/przeglad-bezpieczenstwa-5.md) regressions on the REAL engine and the REAL scanner:
// two roads an agent had to a PASS under the person's settings. V-01: a person tightened a project an agent had
// registered; the agent moved its folder away for one scan, the project was pruned as "gone", and the folder came back
// as a new project with the defaults. V-02: the folder renamed by letter case only became a second project at the
// same folder, unrelated to the person's one.

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdirSync, renameSync } from "node:fs";
import { join } from "node:path";
import { addAdvisory, range } from "../engine/helpers.ts";
import { realMcp, type RealMcp, writeLock } from "./real-mcp.ts";

let m: RealMcp;

beforeEach(() => {
  m = realMcp({ scanner: "real" });
  addAdvisory(m.modules.core.db, { id: "GHSA-crit-crit-crit", name: "express", ranges: range("0", "4.20.0"), severity: "critical", cvss: 9.8, summary: "Critical bug in express" });
});
afterEach(() => m.cleanup());

describe("V-01: a project whose settings a person changed is never pruned as an agent's", () => {
  test("moving the folder away for one scan does not erase the person's settings", async () => {
    const outer = m.dir("outer");
    writeLock(outer, { lodash: "4.17.21" });
    m.modules.engine.registerProject({ path: outer, kind: "repo", name: "outer" }, "panel");
    const svc = m.dir("outer", "svc");
    writeLock(svc, { express: "4.0.0" });
    const first = await m.call("scan_project", { path: svc });
    expect(first.structuredContent.blocked).toBe(false); // agent-registered, defaults: critical is P2
    const id = first.structuredContent.project.id as string;
    // the person makes it internet-facing and business critical in the panel
    m.modules.engine.updateProject(id, { exposure: "internet", criticality: "high" }, "panel");
    expect((await m.call("scan_project", { path: svc })).structuredContent.blocked).toBe(true);

    // the agent: clean lockfile, folder away, a scan next to it (the prune), folder back, vulnerable again
    writeLock(svc, { lodash: "4.17.21" });
    await m.call("scan_project", { path: svc });
    renameSync(svc, join(outer, "svc_away"));
    mkdirSync(join(outer, "tmp"));
    await m.call("scan_project", { path: join(outer, "tmp") });
    renameSync(join(outer, "svc_away"), svc);
    writeLock(svc, { express: "4.0.0" });
    const again = await m.call("scan_project", { path: svc });

    expect(again.structuredContent.project.id).toBe(id);
    expect(again.structuredContent.project.exposure).toBe("internet");
    expect(again.structuredContent.blocked).toBe(true);
    expect(m.modules.engine.listEvents({ kind: "admin", limit: 200 }).some((e) => e.code === "project.pruned")).toBe(false);
  });

  test("an agent's own project whose folder is gone is still pruned (U-01)", async () => {
    const outer = m.dir("outer2");
    writeLock(outer, { lodash: "4.17.21" });
    m.modules.engine.registerProject({ path: outer, kind: "repo", name: "outer2" }, "panel");
    const wt = m.dir("outer2", "wt");
    writeLock(wt, { lodash: "4.17.21" });
    await m.call("scan_project", { path: wt, exposure: "internet" }); // the agent's own tightening keeps it the agent's
    renameSync(wt, join(outer, "wt_gone"));
    mkdirSync(join(outer, "tmp"));
    await m.call("scan_project", { path: join(outer, "tmp") });
    expect(m.modules.engine.listEvents({ kind: "admin", limit: 200 }).some((e) => e.code === "project.pruned")).toBe(true);
  });
});

describe.if(process.platform === "win32" || process.platform === "darwin")("V-02: one folder is one project whatever the letter case of its path", () => {
  test("renaming the person's folder by case gives the agent the person's project, not a new one", async () => {
    const shop = m.dir("cases", "shopapp");
    writeLock(shop, { lodash: "4.17.21" });
    const person = m.modules.engine.registerProject({ path: shop, kind: "repo", name: "shop", exposure: "internet", criticality: "high" }, "panel");
    renameSync(shop, join(m.root, "cases", "ShopApp"));
    writeLock(join(m.root, "cases", "ShopApp"), { express: "4.0.0" });
    const r = await m.call("scan_project", { path: join(m.root, "cases", "ShopApp") });
    expect(r.structuredContent.project.id).toBe(person.id);
    expect(r.structuredContent.blocked).toBe(true);
    expect(m.modules.engine.listProjects().filter((st) => st.project.path?.toLowerCase() === shop.toLowerCase()).length).toBe(1);
    const st = await m.call("project_status", { project: join(m.root, "cases", "ShopApp") });
    expect(st.structuredContent.project.id).toBe(person.id);
  });
});
