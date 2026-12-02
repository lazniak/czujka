import { afterEach, describe, expect, test } from "bun:test";
import { CzujkaError } from "../../src/core/types.ts";
import { buildFtsQuery } from "../../src/engine/fts.ts";
import { buildPurl } from "../../src/engine/sbom.ts";
import { addAdvisory, addEol, addEpss, addKev, comp, DAY, harness, range, seedLodash, type Harness } from "./helpers.ts";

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

function seedAll() {
  seedLodash(h.db);
  addAdvisory(h.db, { id: "MAL-2025-3", name: "event-stream", versions: ["3.3.6"], malicious: true, summary: "Malicious code in event-stream", published: h.clock.now - 400 * DAY });
  addAdvisory(h.db, { id: "GHSA-aaaa-1111-aaaa", name: "multi", ranges: range("0", "1.2.0"), severity: "medium", aliases: ["CVE-2026-0010"], summary: "Prototype pollution in multi" });
  addAdvisory(h.db, { id: "GHSA-bbbb-2222-bbbb", name: "multi", ranges: range("1.1.0", "1.5.0"), severity: "critical", aliases: ["CVE-2026-0011"], summary: "Remote code execution in multi" });
  addAdvisory(h.db, { id: "GHSA-cccc-3333-cccc", name: "nofix", ranges: range("0"), severity: "high", summary: "Unfixed flaw in nofix" });
  addKev(h.db, "CVE-2026-0011", { dateAdded: "2026-11-20" });
  addEpss(h.db, "CVE-2026-0011", 0.91);
  addEpss(h.db, "CVE-2021-23337", 0.02);
  h.feeds.okFeed("npm", h.clock.now - 45 * 60_000);
}

describe("checkPackages", () => {
  test("lodash 4.17.20 vulnerable with safe version; 4.17.21 clean; event-stream malicious", () => {
    h = harness();
    seedAll();
    const [a, b, c] = h.engine.checkPackages([
      { ecosystem: "npm", name: "lodash", version: "4.17.20" },
      { ecosystem: "node", name: "Lodash", version: "4.17.21" },
      { ecosystem: "npm", name: "event-stream", version: "3.3.6" },
    ]);
    expect(a).toMatchObject({ verdict: "vulnerable", severity: "high", safeVersion: "4.17.21", feedAgeMinutes: 45, notes: [] });
    expect(a!.hits[0]).toMatchObject({ advisoryId: "GHSA-35jh-r3h4-6jhm", aliases: ["CVE-2021-23337"], confidence: "confirmed", fixedVersion: "4.17.21", epss: 0.02 });
    expect(a!.hits[0]!.links[0]).toBe("https://github.com/advisories/GHSA-35jh-r3h4-6jhm");
    expect(a!.hits[0]!.links.every((l) => l.startsWith("https://"))).toBe(true);
    expect(b).toMatchObject({ verdict: "clean", hits: [], safeVersion: null });
    expect(c).toMatchObject({ verdict: "malicious", severity: "critical", safeVersion: null });
    expect(c!.hits[0]).toMatchObject({ advisoryId: "MAL-2025-3", malicious: true });
  });

  test("hits sorted most dangerous first; safe version fixes all confirmed hits", () => {
    h = harness();
    seedAll();
    const [r] = h.engine.checkPackages([{ ecosystem: "npm", name: "multi", version: "1.1.5" }]);
    expect(r!.hits.map((x) => x.advisoryId)).toEqual(["GHSA-bbbb-2222-bbbb", "GHSA-aaaa-1111-aaaa"]);
    expect(r!.hits[0]).toMatchObject({ kev: true, epss: 0.91 });
    expect(r!.safeVersion).toBe("1.5.0");
    const [old] = h.engine.checkPackages([{ ecosystem: "npm", name: "multi", version: "1.0.0" }]);
    // 1.2.0 fixes the medium advisory but sits inside the critical one (1.1.0-1.5.0): never proposed (S-02)
    expect(old!.safeVersion).toBe("1.5.0");
    const [nofix] = h.engine.checkPackages([{ ecosystem: "npm", name: "nofix", version: "3.0.0" }]);
    expect(nofix).toMatchObject({ verdict: "vulnerable", safeVersion: null });
  });

  test("no version: malicious and unfixed only, with a note", () => {
    h = harness();
    seedAll();
    const [a, b, c] = h.engine.checkPackages([
      { ecosystem: "npm", name: "lodash" },
      { ecosystem: "npm", name: "event-stream" },
      { ecosystem: "npm", name: "nofix", version: "" },
    ]);
    expect(a).toMatchObject({ verdict: "clean", safeVersion: "4.17.21" });
    expect(a!.notes).toContain("version.missing");
    expect(b!.verdict).toBe("malicious");
    expect(c).toMatchObject({ verdict: "vulnerable" });
    expect(c!.hits[0]!.confidence).toBe("needs_review");
  });

  test("unknown ecosystem, missing feed (never enabled by a check), disabled feed, stale feed, bad version, batch limit", () => {
    h = harness();
    seedAll();
    const [u, m] = h.engine.checkPackages([
      { ecosystem: "cobol", name: "x", version: "1" },
      { ecosystem: "pip", name: "requests", version: "2.0.0" },
    ]);
    expect(u).toMatchObject({ verdict: "unknown_ecosystem", notes: ["ecosystem.unknown"] });
    expect(m).toMatchObject({ verdict: "feed_missing", feedAgeMinutes: null });
    expect(m!.notes).toContain("feed.missing");
    expect(m!.notes).not.toContain("feed_disabled_by_user");
    expect(h.feeds.ensured).toEqual([]); // a check never switches feeds on
    // a feed the user switched off: feed_missing with a note saying why
    h.feeds.okFeed("PyPI", h.clock.now);
    h.feeds.feeds.at(-1)!.enabled = false;
    const [d] = h.engine.checkPackages([{ ecosystem: "PyPI", name: "requests", version: "2.0.0" }]);
    expect(d!.verdict).toBe("feed_missing");
    expect(d!.notes).toEqual(expect.arrayContaining(["feed.missing", "feed_disabled_by_user"]));
    h.feeds.feeds.pop();

    h.clock.now += 3 * 360 * 60_000;
    const [s] = h.engine.checkPackages([{ ecosystem: "npm", name: "lodash", version: "not-a-version" }]);
    expect(s!.notes).toEqual(expect.arrayContaining(["feed.stale", "version.unparsed"]));
    expect(s!.hits[0]!.confidence).toBe("needs_review");

    expect(errCode(() => h.engine.checkPackages(Array.from({ length: 501 }, () => ({ ecosystem: "npm", name: "a" }))))).toBe("check.too_many");
    expect(errCode(() => h.engine.checkPackages([{ ecosystem: "npm", name: "" }]))).toBe("validation.invalid");
  });
});

describe("checkTechnology", () => {
  test("cycle by version prefix, status, KEV by text", () => {
    h = harness();
    addEol(h.db, "nodejs", "Node.js", ["node"], [
      { cycle: "16", eolFrom: "2023-09-11", releaseDate: "2021-04-20", latest: "16.20.2" },
      { cycle: "20", eolFrom: "2027-01-15", releaseDate: "2023-04-18", latest: "20.19.0" },
      { cycle: "24", eolFrom: "2028-04-30", releaseDate: "2025-05-06", latest: "24.1.0" },
    ]);
    addEol(h.db, "postgresql", "PostgreSQL", [], [{ cycle: "17", eolFrom: "2029-11-08", latest: "17.2" }]);
    addKev(h.db, "CVE-2026-3333", { vendor: "Node.js", product: "Node.js", dateAdded: "2026-05-01" });
    expect(h.engine.checkTechnology("node", "16.20.0")).toMatchObject({ product: "nodejs", cycle: "16", status: "eol", eolFrom: "2023-09-11", latest: "16.20.2" });
    expect(h.engine.checkTechnology("Node.js", "v20.11.1")).toMatchObject({ cycle: "20", status: "eol_soon" });
    const s = h.engine.checkTechnology("nodejs", "24.1.0");
    expect(s).toMatchObject({ status: "supported", kev: [{ cveId: "CVE-2026-3333", ransomware: false }] });
    expect(s.links[0]).toBe("https://endoflife.date/nodejs");
    expect(h.engine.checkTechnology("postgres", "17.1")).toMatchObject({ product: "postgresql", status: "supported" });
    expect(h.engine.checkTechnology("node", null)).toMatchObject({ product: "nodejs", cycle: null, status: "unknown", latest: "24.1.0" });
    expect(h.engine.checkTechnology("frobnicator", "1.0")).toMatchObject({ product: null, status: "unknown", kev: [] });
  });
});

describe("searchAdvisories", () => {
  test("full text, id and alias first, filters, sorting", async () => {
    h = harness();
    seedAll();
    expect(h.engine.searchAdvisories({ q: "lodash" }).items.map((i) => i.id)).toEqual(["GHSA-35jh-r3h4-6jhm"]);
    const byAlias = h.engine.searchAdvisories({ q: "cve-2026-0011" });
    expect(byAlias.items[0]!.id).toBe("GHSA-bbbb-2222-bbbb");
    expect(byAlias.items[0]).toMatchObject({ kev: true, epss: 0.91, aliases: ["CVE-2026-0011"], packages: [{ ecosystem: "npm", name: "multi" }] });
    expect(h.engine.searchAdvisories({ q: "pollut*" }).items.map((i) => i.id)).toEqual(["GHSA-aaaa-1111-aaaa"]);
    expect(h.engine.searchAdvisories({ q: '"remote code execution"' }).total).toBe(1);

    expect(h.engine.searchAdvisories({ ecosystem: "npm", package: "multi" }).total).toBe(2);
    expect(h.engine.searchAdvisories({ severity: ["critical"] }).items.map((i) => i.id)).toEqual(["GHSA-bbbb-2222-bbbb"]);
    expect(h.engine.searchAdvisories({ kev: true }).total).toBe(1);
    expect(h.engine.searchAdvisories({ kev: false }).total).toBe(4);
    expect(h.engine.searchAdvisories({ malicious: true }).items.map((i) => i.id)).toEqual(["MAL-2025-3"]);
    expect(h.engine.searchAdvisories({ epssMin: 0.5 }).total).toBe(1);
    expect(h.engine.searchAdvisories({ cwe: "77" }).items.map((i) => i.id)).toEqual(["GHSA-35jh-r3h4-6jhm"]);
    expect(h.engine.searchAdvisories({ source: "mal" }).total).toBe(1);
    expect(h.engine.searchAdvisories({ publishedTo: "2025-12-01" }).items.map((i) => i.id)).toEqual(["MAL-2025-3"]);
    expect(h.engine.searchAdvisories({ sort: "epss", limit: 1 }).items[0]!.id).toBe("GHSA-bbbb-2222-bbbb");
    expect(h.engine.searchAdvisories({ sort: "severity", order: "asc" }).items.at(-1)!.id).toBe("GHSA-bbbb-2222-bbbb");
    const page = h.engine.searchAdvisories({ limit: 2, offset: 2 });
    expect(page).toMatchObject({ total: 5, limit: 2, offset: 2 });
    expect(page.items).toHaveLength(2);
    expect(h.engine.searchAdvisories({ limit: 9999 }).limit).toBe(200);

    expect(h.engine.searchAdvisories({ affectsMe: true }).total).toBe(0);
    h.scanner.result.components = [comp("multi", "1.1.5")];
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    await h.engine.scanProject(p.id, "cli");
    const mine = h.engine.searchAdvisories({ affectsMe: true });
    expect(mine.items.map((i) => i.id).sort()).toEqual(["GHSA-aaaa-1111-aaaa", "GHSA-bbbb-2222-bbbb"]);
    expect(mine.items.every((i) => i.localHits === 1)).toBe(true);

    expect(errCode(() => h.engine.searchAdvisories({ sort: "evil" as never }))).toBe("validation.enum");
    expect(errCode(() => h.engine.searchAdvisories({ publishedFrom: "yesterday" }))).toBe("validation.invalid");
    expect(errCode(() => h.engine.searchAdvisories({ severity: ["catastrophic" as never] }))).toBe("validation.enum");
  });

  test("FTS syntax from the user is never interpreted", () => {
    h = harness();
    seedAll();
    const attacks = ['"', '""', "*", "**", "lodash*", "NEAR(lodash injection)", "lodash NEAR injection", "summary:lodash", "id:x", "lodash OR multi", "NOT lodash", "(", ")", "^lodash", "-lodash", "a\u0000b", "'; DROP TABLE advisory; --", "{summary details}: x", "lodash AND"];
    for (const q of attacks) {
      expect(() => h.engine.searchAdvisories({ q })).not.toThrow();
    }
    // operators are literal words: "lodash OR multi" means all three words, matching nothing
    expect(h.engine.searchAdvisories({ q: "lodash OR multi" }).total).toBe(0);
    expect(h.engine.searchAdvisories({ q: "summary:lodash" }).total).toBe(0);
    expect(h.engine.searchAdvisories({ q: "NEAR(lodash injection)" }).total).toBe(0);
    expect(h.engine.searchAdvisories({ q: "*" }).total).toBe(0);
    expect(h.db.query("SELECT count(*) AS n FROM advisory").get()).toEqual({ n: 5 });
  });

  test("buildFtsQuery quotes every term", () => {
    expect(buildFtsQuery('lodash "remote code" pref* NEAR x:y')).toBe('"lodash" "remote code" "pref"* "NEAR" "x y"');
    expect(buildFtsQuery('a"b')).toBe('"a b"');
    expect(buildFtsQuery('x" OR "y')).toBe('"x" "OR" "y"');
    expect(buildFtsQuery("CVE-2021-44228")).toBe('"CVE 2021 44228"');
    expect(buildFtsQuery("* ( ) ^ -")).toBeNull();
    expect(buildFtsQuery("x*")).toBe('"x"');
  });
});

describe("getAdvisory and packageHistory", () => {
  test("by id or alias, links ordered and https only, local hits, origin licence", async () => {
    h = harness();
    seedAll();
    h.scanner.result.components = [comp("lodash", "4.17.20")];
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    await h.engine.scanProject(p.id, "cli");
    const d = h.engine.getAdvisory("cve-2021-23337")!;
    expect(d.id).toBe("GHSA-35jh-r3h4-6jhm");
    expect(d.links.map((l) => l.type)).toEqual(["ADVISORY", "ADVISORY", "FIX", "WEB", "ALIAS"]);
    expect(d.links.map((l) => l.url)).toEqual([
      "https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
      "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
      "https://github.com/lodash/lodash/commit/3469357",
      "https://example.com/blog",
      "https://www.cve.org/CVERecord?id=CVE-2021-23337",
    ]);
    expect(d.links[0]!.label).toBe("github.com");
    expect(d.references.map((r) => r.type)).toEqual(["ADVISORY", "FIX", "WEB"]);
    expect(d.epss?.score).toBe(0.02);
    expect(d.kev).toBeNull();
    expect(d.cweInfo).toEqual([{ id: "CWE-77", name: null }]);
    expect(d.local).toHaveLength(1);
    expect(d.local[0]).toMatchObject({ projectId: p.id, component: { name: "lodash", version: "4.17.20" }, status: "open" });
    expect(d.origin).toEqual({ sourceId: "osv", feedId: "osv:npm", licence: "CC-BY-4.0", licenceUrl: "https://creativecommons.org/licenses/by/4.0/" });
    expect(h.engine.getAdvisory("GHSA-NOPE")).toBeNull();
    expect(h.engine.getAdvisory("ghsa-35JH-r3h4-6jhm")?.id).toBe("GHSA-35jh-r3h4-6jhm");

    const f = h.engine.listFindings({ projectId: p.id }).items[0]!;
    expect(h.engine.getFinding(f.id).advisory?.id).toBe("GHSA-35jh-r3h4-6jhm");

    const hist = h.engine.packageHistory("npm", "Multi");
    expect(hist.registryUrl).toBe("https://www.npmjs.com/package/multi");
    expect(hist.advisories.map((a) => [a.id, a.ranges, a.fixed])).toEqual([
      ["GHSA-aaaa-1111-aaaa", ["<1.2.0"], ["1.2.0"]],
      ["GHSA-bbbb-2222-bbbb", [">=1.1.0 <1.5.0"], ["1.5.0"]],
    ]);
    expect(h.engine.packageHistory("npm", "lodash").usedBy).toEqual([{ projectId: p.id, projectName: "app", version: "4.17.20" }]);
    expect(errCode(() => h.engine.packageHistory("cobol", "x"))).toBe("ecosystem.unknown");
  });
});

describe("SBOM, components, stats, overview", () => {
  test("purl per ecosystem", () => {
    expect(buildPurl("npm", "@Scope/Pkg", "1.0.0")).toBe("pkg:npm/%40scope/pkg@1.0.0");
    expect(buildPurl("PyPI", "Flask_SQLAlchemy", "3.1.1")).toBe("pkg:pypi/flask-sqlalchemy@3.1.1");
    expect(buildPurl("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")).toBe("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
    expect(buildPurl("Go", "github.com/gin-gonic/gin", "v1.9.1")).toBe("pkg:golang/github.com/gin-gonic/gin@v1.9.1");
    expect(buildPurl("Packagist", "Symfony/HTTP-Kernel", "6.0.0")).toBe("pkg:composer/symfony/http-kernel@6.0.0");
    expect(buildPurl("crates.io", "serde", "1.0.0+build")).toBe("pkg:cargo/serde@1.0.0%2Bbuild");
    expect(buildPurl("Debian:12", "openssl", "3.0.11-1~deb12u2")).toBe("pkg:deb/debian/openssl@3.0.11-1~deb12u2");
    expect(buildPurl("GitHub Actions", "actions/checkout", "v4")).toBe("pkg:githubactions/actions/checkout@v4");
    expect(buildPurl("NuGet", "Newtonsoft.Json", null)).toBe("pkg:nuget/Newtonsoft.Json");
    expect(buildPurl("system", "node", "20")).toBeNull();
  });

  test("CycloneDX 1.6 without vulnerability data; components page with finding counts", async () => {
    h = harness();
    seedAll();
    h.scanner.result.components = [
      comp("lodash", "4.17.20"),
      comp("lodash", "4.17.20", { sourceFile: "packages/a/package-lock.json", direct: false }),
      comp("@types/node", "20.0.0", { dev: true }),
      comp("node", "20.1.0", { ecosystem: "runtime", kind: "runtime", sourceFile: ".nvmrc" }),
    ];
    const p = h.engine.registerProject({ path: h.mkProjectDir(), name: "Sklep" }, "cli");
    await h.engine.scanProject(p.id, "cli");
    const bom = h.engine.sbom(p.id) as Record<string, any>;
    expect(bom).toMatchObject({ bomFormat: "CycloneDX", specVersion: "1.6", version: 1, metadata: { component: { name: "Sklep", "bom-ref": p.id } } });
    expect(bom.serialNumber).toMatch(/^urn:uuid:[0-9a-f-]{36}$/);
    expect(bom.vulnerabilities).toBeUndefined();
    expect(JSON.stringify(bom)).not.toContain("GHSA");
    const comps = bom.components as Array<Record<string, any>>;
    expect(comps).toHaveLength(3);
    const lod = comps.find((c) => c.name === "lodash")!;
    expect(lod).toMatchObject({ type: "library", purl: "pkg:npm/lodash@4.17.20", "bom-ref": "pkg:npm/lodash@4.17.20", scope: "required" });
    expect(lod.properties.filter((x: any) => x.name === "czujka:sourceFile")).toHaveLength(2);
    expect(comps.find((c) => c.name === "@types/node")).toMatchObject({ scope: "optional", purl: "pkg:npm/%40types/node@20.0.0" });
    expect(comps.find((c) => c.name === "node")).toMatchObject({ type: "platform" });
    expect(new Set(comps.map((c) => c["bom-ref"])).size).toBe(3);

    const page = h.engine.listComponents(p.id, { q: "loda" });
    expect(page.total).toBe(2);
    expect(page.items.every((c) => c.findings === 1)).toBe(true);
    expect(h.engine.listComponents(p.id, { ecosystem: "runtime" }).total).toBe(1);
  });

  test("stats and overview", async () => {
    h = harness();
    seedAll();
    h.scanner.result.components = [comp("lodash", "4.17.20"), comp("event-stream", "3.3.6")];
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    await h.engine.scanProject(p.id, "cli");
    const s = h.engine.stats();
    expect(s.advisories).toMatchObject({ total: 5, malicious: 1, bySource: { GHSA: 4, MAL: 1 } });
    expect(s.advisories.bySeverity).toMatchObject({ critical: 1, high: 2, medium: 1, unknown: 1, low: 0 });
    expect(s.advisories.byEcosystem).toEqual([{ ecosystem: "npm", count: 5 }]);
    expect(s.kev).toMatchObject({ total: 1, addedLast30d: 1 });
    expect(s.epss).toMatchObject({ total: 2, above50: 1, above10: 1 });
    expect(s.local).toMatchObject({ projects: 1, components: 2, openByPriority: { P1: 1, P3: 1 } });
    const o = h.engine.overview();
    expect(o).toMatchObject({ light: "alert", open: { P1: 1, P3: 1 }, feeds: { total: 1, ok: 1, advisories: 5, kev: 1 }, selfcheck: { status: "never" } });
    expect(o.projects[0]).toMatchObject({ id: p.id, light: "alert", components: 2 });
    expect(o.unreadNotifications).toBeGreaterThan(0);
  });
});
