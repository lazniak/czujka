// touchedTruncated: a feed run that touched more advisories than touchedAdvisories holds (cap 5000) must make the
// engine re-match everything. Narrowing to a cut list misses the packages of the ids that did not fit.

import { afterEach, expect, test } from "bun:test";
import type { FeedUpdateResult } from "../../src/core/types.ts";
import { addAdvisory, comp, harness, range, type Harness } from "./helpers.ts";

let h: Harness;
afterEach(() => h?.cleanup());

const result = (over: Partial<FeedUpdateResult>): FeedUpdateResult => ({
  feedId: "osv:npm", outcome: "updated", records: 6000, added: 6000, changed: 0, removed: 0, bytes: 1, durationMs: 1, touchedAdvisories: [], touchedTruncated: false, ...over,
});

async function setup() {
  h = harness();
  h.scanner.result = { ...h.scanner.result, components: [comp("express", "4.0.0")], files: ["package-lock.json"] };
  const p = h.engine.registerProject({ path: h.mkProjectDir(), exposure: "internal" }, "cli");
  await h.engine.scanProject(p.id, "cli");
  expect(h.engine.listFindings({ projectId: p.id }).total).toBe(0);
  h.engine.start();
  // the run added this one too, but its id did not fit into the capped list
  addAdvisory(h.db, { id: "GHSA-cut0-cut0-cut0", name: "express", ranges: range("0", "4.20.0"), severity: "high" });
  const listed = Array.from({ length: 5000 }, (_, i) => `GHSA-list-${String(i).padStart(4, "0")}-xxxx`);
  return { p, listed };
}

test("a cut list (touchedTruncated) re-matches everything: the advisory that did not fit is found", async () => {
  const { p, listed } = await setup();
  h.bus.emit("feed.finished", result({ touchedAdvisories: listed, touchedTruncated: true }));
  h.internal().flushRematch();
  expect(h.engine.listFindings({ projectId: p.id }).items.map((f) => f.refId)).toEqual(["GHSA-cut0-cut0-cut0"]);
});

test("a complete list stays narrowed (the same ids without the flag do not reach express)", async () => {
  const { p, listed } = await setup();
  h.bus.emit("feed.finished", result({ touchedAdvisories: listed, touchedTruncated: false }));
  h.internal().flushRematch();
  expect(h.engine.listFindings({ projectId: p.id }).total).toBe(0);
});
