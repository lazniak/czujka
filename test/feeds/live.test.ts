// Live test against the real sources. Runs only with CZUJKA_LIVE=1 (network, a few MB).
// CZUJKA_LIVE_BIG=1 adds the npm dump (~223 MB) to measure the largest import.

import { afterAll, expect, test } from "bun:test";
import { statSync } from "node:fs";
import { createFeeds } from "../../src/feeds/index.ts";
import { makeCore } from "./helpers.ts";

const live = process.env.CZUJKA_LIVE === "1";
const big = process.env.CZUJKA_LIVE_BIG === "1";
const core = live ? makeCore({}, "live.db") : null;
if (core) core.now = () => Date.now();
const feeds = core ? createFeeds(core) : null;
afterAll(() => {
  if (core) {
    const file = (core.db as unknown as { filename: string }).filename;
    core.db.run("PRAGMA wal_checkpoint(TRUNCATE)");
    console.log(`[live] database size: ${(statSync(file).size / 1e6).toFixed(1)} MB`);
  }
  core?.cleanup();
});

const ids = ["kev", "epss", "eol", "cwe", "osv:Hex", "osv:Pub", ...(big ? ["osv:npm"] : [])];

for (const id of ids) {
  test.skipIf(!live)(`live update ${id}`, async () => {
    const r = await feeds!.update(id, { force: true });
    console.log(`[live] ${id}: ${r.outcome} records=${r.records} added=${r.added} bytes=${r.bytes} ms=${r.durationMs}${r.errorCode ? ` error=${r.errorCode}` : ""}`);
    expect(r.outcome).toBe("updated");
    expect(r.records).toBeGreaterThan(0);
    // Second run must be a cheap no-op (304, same hash, or incremental check).
    const again = await feeds!.update(id);
    console.log(`[live] ${id} again: ${again.outcome} bytes=${again.bytes} ms=${again.durationMs}`);
    expect(again.outcome === "unchanged" || again.outcome === "updated").toBe(true);
  }, 900_000);
}

test.skipIf(!live)("live: outbound log only shows allowlisted hosts", () => {
  const hosts = new Set(core!.db.query<{ data: string }, []>("SELECT data FROM event WHERE kind = 'outbound'").all().map((r) => JSON.parse(r.data).host as string));
  const allowed = new Set(feeds!.outbound.allowedHosts());
  for (const h of hosts) expect(allowed.has(h)).toBe(true);
});
