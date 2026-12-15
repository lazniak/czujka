// CVE-level data of the optional NVD and CVE List feeds in the engine: it fills only what an advisory lacks
// (score, severity, CWE), never makes a finding of its own, and CPE ranges appear only in the technology check.

import { afterEach, describe, expect, test } from "bun:test";
import type { Db } from "../../src/core/db.ts";
import { compareLoose, cpeCovers, cpePairs } from "../../src/engine/cvedata.ts";
import { addAdvisory, addEol, addKev, comp, harness, range, type Harness } from "./helpers.ts";

let h: Harness;
afterEach(() => h?.cleanup());

function addCve(db: Db, cve: string, feedId: "nvd" | "cvelist", o: { v3?: number | null; v4?: number | null; cwe?: string[]; state?: string } = {}): void {
  db.run(
    "INSERT INTO cve_info (cve_id, feed_id, state, published, modified, cvss3_score, cvss3_vector, cvss4_score, cvss4_vector, cwe, summary, sig) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
    [cve, feedId, o.state ?? (feedId === "nvd" ? "Analyzed" : "PUBLISHED"), 1, 2, o.v3 ?? null, o.v3 != null ? "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" : null, o.v4 ?? null, null, JSON.stringify(o.cwe ?? []), `Summary of ${cve}.`, "x"],
  );
}
function addCpe(db: Db, cve: string, vendor: string, product: string, r: { version?: string; si?: string; se?: string; ei?: string; ee?: string }): void {
  db.run("INSERT INTO cve_cpe (cve_id, vendor, product, version, start_incl, start_excl, end_incl, end_excl) VALUES (?,?,?,?,?,?,?,?)", [cve, vendor, product, r.version ?? null, r.si ?? null, r.se ?? null, r.ei ?? null, r.ee ?? null]);
}

describe("enrichment", () => {
  test("an advisory without score or CWE gets them; its own values win; rejected CVEs are never used", () => {
    h = harness();
    addAdvisory(h.db, { id: "GHSA-noscore-0001", name: "a", ranges: range("0", "2.0.0"), aliases: ["CVE-2026-1001"] });
    addAdvisory(h.db, { id: "GHSA-ownscore-001", name: "b", ranges: range("0", "2.0.0"), severity: "low", cvss: 2.1, cwe: ["CWE-1"], aliases: ["CVE-2026-1002"] });
    addAdvisory(h.db, { id: "GHSA-rejected-001", name: "c", ranges: range("0", "2.0.0"), aliases: ["CVE-2026-1003"] });
    addAdvisory(h.db, { id: "GHSA-related-0001", name: "d", ranges: range("0", "2.0.0"), related: ["CVE-2026-1001"] });
    addCve(h.db, "CVE-2026-1001", "nvd", { v3: 9.8, cwe: ["CWE-79"] });
    addCve(h.db, "CVE-2026-1001", "cvelist", { v3: 7.5 });
    addCve(h.db, "CVE-2026-1002", "nvd", { v3: 9.9, cwe: ["CWE-2"] });
    addCve(h.db, "CVE-2026-1003", "nvd", { v3: 9.9, state: "Rejected", cwe: ["CWE-3"] });

    const a = h.engine.getAdvisory("GHSA-noscore-0001")!;
    // CVE List (the CNA) first for the score; CWE from the first row that has any
    expect(a).toMatchObject({ severity: "high", cvssScore: 7.5, cwe: ["CWE-79"], enriched: { cvss: "cvelist", severity: "cvelist", cwe: "nvd" } });
    expect(a.cveData!.map((c) => c.feedId)).toEqual(["cvelist", "nvd"]);
    expect(a.cweInfo).toEqual([{ id: "CWE-79", name: null }]);

    const b = h.engine.getAdvisory("GHSA-ownscore-001")!;
    expect(b).toMatchObject({ severity: "low", cvssScore: 2.1, cwe: ["CWE-1"], enriched: {} });
    expect(b.cveData).toHaveLength(1);

    const c = h.engine.getAdvisory("GHSA-rejected-001")!;
    expect(c).toMatchObject({ severity: "unknown", cvssScore: null, cwe: [], enriched: {} });
    expect(c.cveData![0]).toMatchObject({ rejected: true, state: "Rejected" });

    // a "related" CVE is another vulnerability: never used
    const d = h.engine.getAdvisory("GHSA-related-0001")!;
    expect(d).toMatchObject({ severity: "unknown", cveData: [] });
  });

  test("findings: the severity of the existing finding rises, no finding is added", async () => {
    h = harness();
    addAdvisory(h.db, { id: "GHSA-noscore-0001", name: "a", ranges: range("0", "2.0.0"), aliases: ["CVE-2026-1001"] });
    addCve(h.db, "CVE-2026-1001", "nvd", { v3: 9.8 });
    // a CVE with a CPE for a package that has no advisory: no finding comes from it
    addCve(h.db, "CVE-2026-2000", "nvd", { v3: 9.8 });
    addCpe(h.db, "CVE-2026-2000", "b", "b", { ee: "9.0.0" });
    h.scanner.result.components = [comp("a", "1.0.0"), comp("b", "1.0.0")];
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    await h.engine.scanProject(p.id, "cli");
    const items = h.engine.listFindings({ projectId: p.id }).items;
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ refId: "GHSA-noscore-0001", severity: "critical", priority: "P2" });
  });

  test("nothing changes while both feeds are empty", () => {
    h = harness();
    addAdvisory(h.db, { id: "GHSA-noscore-0001", name: "a", ranges: range("0", "2.0.0"), aliases: ["CVE-2026-1001"] });
    expect(h.engine.getAdvisory("GHSA-noscore-0001")).toMatchObject({ severity: "unknown", cvssScore: null, cveData: [], enriched: {} });
  });
});

describe("technology check with NVD CPE ranges", () => {
  test("lists CVEs whose ranges cover the version, needs a dotted version, skips rejected", () => {
    h = harness();
    addEol(h.db, "nginx", "nginx", [], [{ cycle: "1.24", eolFrom: "2024-04-23", latest: "1.24.0" }]);
    addCve(h.db, "CVE-2024-0001", "nvd", { v3: 7.5 });
    addCpe(h.db, "CVE-2024-0001", "f5", "nginx", { si: "1.20.0", ee: "1.25.3" });
    addCve(h.db, "CVE-2024-0002", "nvd", { v3: 5.3 });
    addCpe(h.db, "CVE-2024-0002", "nginx", "nginx", { version: "1.24.0" });
    addCve(h.db, "CVE-2024-0003", "nvd", { v3: 9.8 });
    addCpe(h.db, "CVE-2024-0003", "f5", "nginx", { ee: "1.22.0" });
    addCve(h.db, "CVE-2024-0004", "nvd", { v3: 9.8, state: "Rejected" });
    addCpe(h.db, "CVE-2024-0004", "f5", "nginx", { ee: "2.0.0" });
    addCve(h.db, "CVE-2024-0005", "nvd", { v3: 6.1 });
    addCpe(h.db, "CVE-2024-0005", "f5", "nginx_plus", { ee: "2.0.0" });
    addKev(h.db, "CVE-2024-0002", { vendor: "F5", product: "Nginx" });

    const t = h.engine.checkTechnology("nginx", "1.24.0");
    expect(t.cves!.map((c) => c.cveId)).toEqual(["CVE-2024-0002", "CVE-2024-0001"]);
    expect(t.cves![0]).toMatchObject({ kev: true, severity: "medium", cpe: "nginx:nginx", range: "=1.24.0" });
    expect(t.cves![1]).toMatchObject({ kev: false, severity: "high", cvssScore: 7.5, cpe: "f5:nginx", range: ">=1.20.0 <1.25.3" });
    expect(t.cvesTotal).toBe(2);
    expect(h.engine.checkTechnology("nginx", "1.24").cves!.map((c) => c.cveId)).toEqual(["CVE-2024-0001"]);
    expect(h.engine.checkTechnology("nginx", "1").cves).toBeUndefined();
    expect(h.engine.checkTechnology("nginx", null).cves).toBeUndefined();
    // the technology check never makes findings
    expect(h.engine.listFindings({}).items).toHaveLength(0);
  });

  test("helpers: product names, loose version order, range checks", () => {
    expect(cpePairs(["nodejs"])).toEqual([["nodejs", "node.js"]]);
    expect(cpePairs(["Redis"])).toEqual([["redis", "redis"]]);
    expect(cpePairs(["curl"])).toEqual([["haxx", "curl"]]);
    expect(cpePairs(["x y!"])).toEqual([]);
    expect(compareLoose("1.1.1k", "1.1.1l")).toBe(-1);
    expect(compareLoose("1.2", "1.2.1")).toBe(-1);
    expect(compareLoose("1.10.0", "1.9.9")).toBe(1);
    expect(compareLoose("2.0.0", "2.0.0")).toBe(0);
    const r = { cve_id: "C", vendor: "v", product: "p", version: null, start_incl: null, start_excl: "1.0", end_incl: "2.0", end_excl: null };
    expect(cpeCovers(r, "1.0")).toBe(false);
    expect(cpeCovers(r, "1.5")).toBe(true);
    expect(cpeCovers(r, "2.0")).toBe(true);
    expect(cpeCovers(r, "2.0.1")).toBe(false);
  });
});
