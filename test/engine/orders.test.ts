import { afterEach, describe, expect, test } from "bun:test";
import { CzujkaError } from "../../src/core/types.ts";
import { addAdvisory, comp, harness, range, seedLodash, type Harness } from "./helpers.ts";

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

async function setup() {
  seedLodash(h.db);
  addAdvisory(h.db, { id: "GHSA-badx-badx-badx", name: "badlib", ranges: range("0", "2.0.0"), severity: "high" });
  h.scanner.result = { ...h.scanner.result, components: [comp("lodash", "4.17.20"), comp("badlib", "1.0.0")] };
  const dir = h.mkProjectDir();
  const p = h.engine.registerProject({ path: dir }, "cli");
  await h.engine.scanProject(p.id, "cli");
  const items = h.engine.listFindings({ projectId: p.id }).items;
  const lodash = items.filter((f) => f.component?.name === "lodash");
  const bad = items.find((f) => f.refId === "GHSA-badx-badx-badx")!;
  return { p, dir, lodash, bad, orders: h.engine.orders! };
}

describe("work orders", () => {
  test("a person creates; agents cannot create or cancel; listed by a folder inside the project", async () => {
    h = harness();
    const { p, dir, lodash, orders } = await setup();
    expect(errCode(() => orders.create({ findingIds: [lodash[0]!.id] }, "mcp:claude-code"))).toBe("order.human_only");
    const o = orders.create({ findingIds: lodash.map((f) => f.id), targetVersion: "4.18.0", note: "on a branch" }, "panel");
    expect(o).toMatchObject({ status: "pending", projectId: p.id, name: "lodash", version: "4.17.20", targetVersion: "4.18.0", note: "on a branch" });
    expect(o.openFindings!.length).toBe(lodash.length);
    expect(orders.list({ path: dir + "/src/app", status: ["pending"] }).map((x) => x.id)).toEqual([o.id]);
    expect(orders.list({ path: dir + "-other" })).toEqual([]);
    expect(orders.activeByFinding([lodash[0]!.id]).get(lodash[0]!.id)).toEqual({ id: o.id, status: "pending" });
    expect(errCode(() => orders.cancel(o.id, "mcp:claude-code"))).toBe("order.human_only");
    expect(orders.cancel(o.id, "panel").status).toBe("cancelled");
    expect(errCode(() => orders.claim(o.id, "mcp:claude-code"))).toBe("order.closed");
  });

  test("claim once; done only when the findings are gone; failed needs a reason", async () => {
    h = harness();
    const { p, lodash, bad, orders } = await setup();
    const o = orders.create({ findingIds: [bad.id] }, "panel");
    expect(orders.claim(o.id, "mcp:a").status).toBe("claimed");
    expect(errCode(() => orders.claim(o.id, "mcp:b"))).toBe("order.already_claimed");
    expect(errCode(() => orders.complete(o.id, "done", "bumped", "mcp:a"))).toBe("order.findings_open");
    expect(errCode(() => orders.complete(o.id, "failed", "no", "mcp:a"))).toBe("order.reason_required");
    const o2 = orders.create({ findingIds: [lodash[0]!.id] }, "panel");
    expect(orders.complete(o2.id, "failed", "lodash 4.18 breaks the build", "mcp:a")).toMatchObject({ status: "failed", result: "lodash 4.18 breaks the build" });
    // the agent upgrades badlib: the scan fixes the finding and closes the order by itself
    h.scanner.result.components = [comp("lodash", "4.17.20"), comp("badlib", "2.0.0")];
    await h.engine.scanProject(p.id, "mcp:a");
    expect(orders.get(o.id)).toMatchObject({ status: "done", closedBy: "czujka" });
    expect(h.engine.listEvents({ kind: "admin" }).some((e) => e.code === "order.closed")).toBe(true);
  });

  test("nothing to order once fixed; one project per order", async () => {
    h = harness();
    const { bad, orders } = await setup();
    h.scanner.result.components = [comp("lodash", "4.17.20")];
    const p2 = h.engine.registerProject({ path: h.mkProjectDir("other") }, "cli");
    await h.engine.scanProject(p2.id, "cli");
    const other = h.engine.listFindings({ projectId: p2.id }).items[0]!;
    expect(errCode(() => orders.create({ findingIds: [bad.id, other.id] }, "panel"))).toBe("order.mixed_projects");
    expect(errCode(() => orders.create({ findingIds: [] }, "panel"))).toBe("validation.required");
  });
});
