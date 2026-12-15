// System scan on Windows: the cycle from windowsCycle() meets the endoflife.date rows, so "Sprawdź komputer"
// reports Windows end of support (including LTSC, which lives longer, and Windows Server).

import { afterEach, describe, expect, test } from "bun:test";
import { windowsCycle } from "../../src/scan/inventory.ts";
import { addEol, harness, type Harness } from "./helpers.ts";

let h: Harness;
afterEach(() => h?.cleanup());

function windowsInventory(product: string, cycle: string) {
  return { platform: "win32", osName: "Windows 11 Pro", osVersion: "10.0.26100", items: [{ product, name: "Windows", version: cycle, kind: "os" as const, via: "registry" }], warnings: [], durationMs: 1 };
}

function seed() {
  addEol(h.db, "windows", "Microsoft Windows", [], [
    { cycle: "11-24h2-w", eolFrom: "2026-10-13", releaseDate: "2024-10-01" },
    { cycle: "11-24h2-e-lts", eolFrom: "2029-10-09", releaseDate: "2024-10-01" },
    { cycle: "11-25h2-w", eolFrom: "2027-10-12", releaseDate: "2025-09-30" },
    { cycle: "10-22h2", eolFrom: "2025-10-14", releaseDate: "2022-10-18" },
  ]);
  addEol(h.db, "windows-server", "Microsoft Windows Server", [], [{ cycle: "2016", eolFrom: "2027-01-12", releaseDate: "2016-10-15" }, { cycle: "2012-r2", eolFrom: "2023-10-10", releaseDate: "2013-11-25" }]);
}

async function scan(build: number, editionId: string, productName = "Windows") {
  const w = windowsCycle({ build, editionId, productName });
  h.scanner.inv = windowsInventory(w.product, w.cycle);
  const s = await h.engine.scanSystem("panel");
  return h.engine.listFindings({ projectId: s.projectId, status: ["open"] }).items.filter((f) => f.kind === "eol").map((f) => f.refId);
}

describe("system scan: Windows end of support", () => {
  test("Windows 11 24H2 Pro is past its end; 24H2 LTSC is not", async () => {
    h = harness();
    seed();
    expect(await scan(26100, "Professional")).toEqual(["eol:windows:11-24h2-w"]);
    expect(await scan(26100, "EnterpriseS")).toEqual([]);
  });

  test("Windows 10 22H2 maps to the single cycle 10-22h2", async () => {
    h = harness();
    seed();
    expect(await scan(19045, "Professional")).toEqual(["eol:windows:10-22h2"]);
  });

  test("Windows Server 2012 R2 by build", async () => {
    h = harness();
    seed();
    expect(await scan(9600, "ServerStandard", "Windows Server 2012 R2 Standard")).toEqual(["eol:windows-server:2012-r2"]);
  });
});
