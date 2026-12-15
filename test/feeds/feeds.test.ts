import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, readdirSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { FeedsModule } from "../../src/core/contracts.ts";
import type { FeedUpdateResult } from "../../src/core/types.ts";
import { createFeeds, recomputeEol } from "../../src/feeds/index.ts";
import { createOutbound } from "../../src/feeds/outbound.ts";
import { allHosts, hostsFor, OSV_BASE } from "../../src/feeds/sources.ts";
import { DEBIAN, GHSA_NPM, MAL, PYSEC, rec } from "./fixtures.ts";
import { buildZip, FakeNet, gz, makeCore } from "./helpers.ts";

let core: ReturnType<typeof makeCore>;
let net: FakeNet;
let feeds: FeedsModule;
const events: Array<{ name: string; payload: unknown }> = [];

beforeEach(() => {
  core = makeCore();
  net = new FakeNet();
  events.length = 0;
  core.bus.onAny((name, payload) => events.push({ name, payload }));
  feeds = createFeeds(core, { outbound: createOutbound({ db: core.db, hostsFor, allHosts, transport: net.transport }) });
});
afterEach(() => {
  feeds.stopScheduler();
  core.cleanup();
});

const zipOf = (recs: unknown[]) => buildZip(recs.map((r) => ({ name: `${(r as { id: string }).id}.json`, data: JSON.stringify(r) })));
const one = <T>(sql: string, ...p: Array<string | number>) => core.db.query<T, Array<string | number>>(sql).get(...p) as T;
const n = (sql: string, ...p: Array<string | number>) => (core.db.query<{ n: number }, Array<string | number>>(sql).get(...p)?.n ?? 0);
const csv = (lines: Array<[string, string]>) => lines.map(([t, id]) => `${t},${id}`).join("\n") + "\n";

test("seed: every known feed has a row; defaults on, optional ones off", () => {
  const list = feeds.list();
  const ids = list.map((f) => f.id);
  for (const id of ["kev", "epss", "eol", "cwe", "osv:npm", "osv:PyPI", "osv:Debian", "euvd"]) expect(ids).toContain(id);
  expect(ids.some((i) => /Wolfi|Chainguard|SUSE/.test(i))).toBe(false);
  expect(list.find((f) => f.id === "osv:npm")!.enabled).toBe(true);
  expect(list.find((f) => f.id === "osv:npm")!.url).toBe(`${OSV_BASE}/npm/all.zip`);
  expect(list.find((f) => f.id === "osv:GitHub Actions")!.url).toBe(`${OSV_BASE}/GitHub%20Actions/all.zip`);
  expect(list.find((f) => f.id === "osv:Debian")!.status).toBe("disabled");
  expect(list.find((f) => f.id === "euvd")!.enabled).toBe(false);
  // Sources expose licences and hosts; the optional NVD and CVE List feeds have their own hosts and stay off.
  const src = feeds.sources();
  expect(src.find((s) => s.id === "osv")!.hosts).toEqual(["osv-vulnerabilities.storage.googleapis.com"]);
  expect(src.find((s) => s.id === "nvd")!.requiredNotice).toBe("This product uses data from the NVD API but is not endorsed or certified by the NVD.");
  expect(src.find((s) => s.id === "nvd")!.hosts).toEqual(["nvd.nist.gov"]);
  expect(list.find((f) => f.id === "nvd")!.enabled).toBe(false);
  expect(list.find((f) => f.id === "cvelist")!.enabled).toBe(false);
  expect(src.find((s) => s.id === "osv-ghsa")!.licenceName).toBe("CC-BY 4.0");
});

test("OSV: full import, incremental check, single-record update, shared advisory across feeds", async () => {
  net.set(`${OSV_BASE}/npm/modified_id.csv`, { body: csv([["2026-12-02T02:45:03.886119508Z", "MAL-2026-20949"], ["2026-10-17T02:55:38Z", "GHSA-35jh-r3h4-6jhm"]]) });
  net.set(`${OSV_BASE}/npm/all.zip`, { body: zipOf([GHSA_NPM, MAL, rec("GHSA-xxxx-yyyy-zzzz")]), etag: '"n1"' });
  const r1 = await feeds.update("osv:npm");
  expect(r1.outcome).toBe("updated");
  expect(r1.added).toBe(3);
  expect(r1.records).toBe(3);
  expect(r1.touchedAdvisories.sort()).toEqual(["GHSA-35jh-r3h4-6jhm", "GHSA-xxxx-yyyy-zzzz", "MAL-2026-20949"]);
  expect(n("SELECT count(*) n FROM advisory")).toBe(3);
  expect(n("SELECT count(*) n FROM affected WHERE ecosystem = 'npm' AND name = 'lodash'")).toBe(1);
  expect(n("SELECT count(*) n FROM alias WHERE alias = 'CVE-2021-23337'")).toBe(1);
  expect(one<{ malicious: number; severity: string }>("SELECT malicious, severity FROM advisory WHERE id = 'MAL-2026-20949'")).toEqual({ malicious: 1, severity: "critical" });
  expect(core.db.query<{ id: string }, []>("SELECT id FROM advisory_fts WHERE advisory_fts MATCH 'lodash'").all().map((r) => r.id)).toEqual(["GHSA-35jh-r3h4-6jhm"]);
  const info = feeds.list().find((f) => f.id === "osv:npm")!;
  expect(info.status).toBe("ok");
  expect(info.records).toBe(3);
  expect(info.sha256).toMatch(/^[0-9a-f]{64}$/);
  expect(events.map((e) => e.name)).toContain("feed.started");
  expect(events.at(-1)!.name).toBe("feed.finished");

  // Second run: incremental. The newest CSV line is re-checked by hash; nothing changes.
  net.set(`${OSV_BASE}/npm/MAL-2026-20949.json`, { body: JSON.stringify(MAL) });
  const callsBefore = net.calls.length;
  const r2 = await feeds.update("osv:npm");
  expect(r2.outcome).toBe("unchanged");
  const newCalls = net.calls.slice(callsBefore).map((c) => c.url);
  expect(newCalls.some((u) => u.endsWith("/all.zip"))).toBe(false);
  expect(net.calls.slice(callsBefore)[0]!.headers["range"]).toMatch(/^bytes=0-/);

  // A new record appears in the CSV: fetched alone.
  const fresh = rec("GHSA-new1-new2-new3", { modified: "2026-12-02T05:00:00Z" });
  net.set(`${OSV_BASE}/npm/modified_id.csv`, { body: csv([["2026-12-02T05:00:00Z", "GHSA-new1-new2-new3"], ["2026-12-02T02:45:03.886119508Z", "MAL-2026-20949"]]) });
  net.set(`${OSV_BASE}/npm/GHSA-new1-new2-new3.json`, { body: JSON.stringify(fresh) });
  const r3 = await feeds.update("osv:npm");
  expect(r3.outcome).toBe("updated");
  expect(r3.added).toBe(1);
  expect(r3.touchedAdvisories).toEqual(["GHSA-new1-new2-new3"]);
  expect(r3.records).toBe(4);

  // PyPI dump also carries the lodash GHSA (same bytes): linked, not rewritten.
  net.set(`${OSV_BASE}/PyPI/all.zip`, { body: zipOf([GHSA_NPM, PYSEC]), etag: '"p1"' });
  const p1 = await feeds.update("osv:PyPI");
  expect(p1.added).toBe(1);
  expect(n("SELECT count(*) n FROM advisory_feed WHERE advisory_id = 'GHSA-35jh-r3h4-6jhm'")).toBe(2);
  // PyPI drops it: still carried by npm, so it stays.
  net.set(`${OSV_BASE}/PyPI/all.zip`, { body: zipOf([PYSEC]), etag: '"p2"' });
  const p2 = await feeds.update("osv:PyPI", { force: true });
  expect(p2.removed).toBe(0);
  expect(n("SELECT count(*) n FROM advisory WHERE id = 'GHSA-35jh-r3h4-6jhm'")).toBe(1);
  // npm drops it too: now it goes, with all child rows.
  net.set(`${OSV_BASE}/npm/all.zip`, { body: zipOf([MAL, rec("GHSA-xxxx-yyyy-zzzz"), fresh]), etag: '"n2"' });
  const r4 = await feeds.update("osv:npm", { force: true });
  expect(r4.removed).toBe(1);
  expect(r4.touchedAdvisories).toContain("GHSA-35jh-r3h4-6jhm");
  expect(n("SELECT count(*) n FROM advisory WHERE id = 'GHSA-35jh-r3h4-6jhm'")).toBe(0);
  expect(n("SELECT count(*) n FROM affected WHERE advisory_id = 'GHSA-35jh-r3h4-6jhm'")).toBe(0);
  expect(n("SELECT count(*) n FROM advisory_fts WHERE advisory_fts MATCH 'lodash'")).toBe(0);
});

test("OSV: a changed record is rewritten, unchanged ones are skipped by hash", async () => {
  const a = rec("GHSA-aaaa-aaaa-aaaa");
  const b = rec("GHSA-bbbb-bbbb-bbbb");
  net.set(`${OSV_BASE}/npm/all.zip`, { body: zipOf([a, b]) });
  await feeds.update("osv:npm");
  net.set(`${OSV_BASE}/npm/all.zip`, { body: zipOf([a, { ...b, summary: "changed text", modified: "2026-12-01T00:00:00Z" }]) });
  const r = await feeds.update("osv:npm", { force: true });
  expect(r.changed).toBe(1);
  expect(r.added).toBe(0);
  expect(r.touchedAdvisories).toEqual(["GHSA-bbbb-bbbb-bbbb"]);
  expect(one<{ summary: string }>("SELECT summary FROM advisory WHERE id = 'GHSA-bbbb-bbbb-bbbb'").summary).toBe("changed text");
  expect(core.db.query("SELECT id FROM advisory_fts WHERE advisory_fts MATCH 'changed'").all().length).toBe(1);
  expect(n("SELECT count(*) n FROM advisory_fts")).toBe(2);
});

test("OSV import keeps the search helpers (migration 2) in step: FTS rowid, ecosystems, CVE set", async () => {
  net.set(`${OSV_BASE}/npm/all.zip`, { body: zipOf([GHSA_NPM, MAL]) });
  await feeds.update("osv:npm");
  // every advisory has its adv_search row with the FTS rowid the importer chose
  expect(n("SELECT count(*) n FROM adv_search")).toBe(2);
  expect(n("SELECT count(*) n FROM adv_search s WHERE s.fts IS NULL OR NOT EXISTS (SELECT 1 FROM advisory_fts f WHERE f.rowid = s.fts AND f.id = s.id)")).toBe(0);
  const lodash = one<{ ecos: number; malicious: number; sev: number }>("SELECT ecos, malicious, sev FROM adv_search WHERE id = 'GHSA-35jh-r3h4-6jhm'");
  const bit = one<{ bit: number }>("SELECT bit FROM eco_bit WHERE ecosystem = 'npm'").bit;
  expect((lodash.ecos >> bit) & 1).toBe(1);
  expect(one<{ cve: string }>("SELECT c.cve FROM adv_cve c JOIN adv_search s ON s.rowid = c.rid WHERE s.id = 'GHSA-35jh-r3h4-6jhm'").cve).toBe("CVE-2021-23337");
  expect(one<{ malicious: number }>("SELECT malicious FROM adv_search WHERE id = 'MAL-2026-20949'").malicious).toBe(1);
  // rewrite and removal follow
  net.set(`${OSV_BASE}/npm/all.zip`, { body: zipOf([MAL]) });
  await feeds.update("osv:npm", { force: true });
  expect(n("SELECT count(*) n FROM adv_search")).toBe(1);
  expect(n("SELECT count(*) n FROM adv_cve")).toBe(0);
});

test("OSV: a name leading out of the archive refuses the whole archive (V-19)", async () => {
  const zip = buildZip([
    { name: "GHSA-good-good-good.json", data: JSON.stringify(rec("GHSA-good-good-good")) },
    { name: "../escape.json", data: JSON.stringify(rec("GHSA-esc1-esc1-esc1")) },
  ]);
  net.set(`${OSV_BASE}/npm/all.zip`, { body: zip });
  const r = await feeds.update("osv:npm");
  expect([r.outcome, r.errorCode]).toEqual(["error", "zip.bad_name"]);
  expect(n("SELECT count(*) n FROM advisory WHERE id IN ('GHSA-good-good-good','GHSA-esc1-esc1-esc1')")).toBe(0);
});

test("OSV: Red Hat, AlmaLinux and Rocky Linux archives load, their record names hold a colon", async () => {
  for (const [eco, id] of [["Red Hat", "RHSA-2019:0975"], ["AlmaLinux", "ALSA-2019:0973"], ["Rocky Linux", "RLSA-2019:0975"]] as const) {
    net.set(`${OSV_BASE}/${encodeURIComponent(eco)}/all.zip`, { body: buildZip([{ name: `${id}.json`, data: JSON.stringify(rec(id)) }]) });
    const r = await feeds.update(`osv:${eco}`, { force: true });
    expect([eco, r.outcome, r.errorCode ?? null]).toEqual([eco, "updated", null]);
    expect(n(`SELECT count(*) n FROM advisory WHERE id = '${id}'`)).toBe(1);
  }
});

test("OSV: invalid records are skipped and counted; names with a folder in the archive are ignored", async () => {
  const zip = buildZip([
    { name: "GHSA-good-good-good.json", data: JSON.stringify(rec("GHSA-good-good-good")) },
    { name: "GHSA-bad1-bad1-bad1.json", data: "{not json" },
    { name: "sub/x.json", data: JSON.stringify(rec("GHSA-sub1-sub1-sub1")) },
    { name: "GHSA-good-good-goo2.json", data: JSON.stringify(rec("GHSA-good-good-goo2")) },
    { name: "GHSA-good-good-goo3.json", data: JSON.stringify(rec("GHSA-good-good-goo3")) },
  ]);
  net.set(`${OSV_BASE}/npm/all.zip`, { body: zip });
  const r = await feeds.update("osv:npm");
  expect(r.outcome).toBe("updated");
  expect(r.records).toBe(3);
  expect(n("SELECT count(*) n FROM advisory WHERE id IN ('GHSA-esc1-esc1-esc1','GHSA-sub1-sub1-sub1')")).toBe(0);
  const ev = core.db.query<{ data: string }, []>("SELECT data FROM event WHERE code = 'feed.updated'").get()!;
  expect(JSON.parse(ev.data).invalid).toBe(1);
});

test("mass-drop guard keeps old data, backoff grows, stale status after three periods", async () => {
  net.set(`${OSV_BASE}/PyPI/all.zip`, { body: zipOf(Array.from({ length: 20 }, (_, i) => rec(`PYSEC-2020-${i + 1}`))) });
  expect((await feeds.update("osv:PyPI")).records).toBe(20);
  net.set(`${OSV_BASE}/PyPI/all.zip`, { body: zipOf(Array.from({ length: 5 }, (_, i) => rec(`PYSEC-2020-${i + 1}`))) });
  const t0 = core.clock.now;
  const r = await feeds.update("osv:PyPI", { force: true });
  expect(r.outcome).toBe("error");
  expect(r.errorCode).toBe("feed.mass_drop");
  expect(r.records).toBe(20);
  expect(n("SELECT count(*) n FROM advisory_feed WHERE feed_id = 'osv:PyPI'")).toBe(20);
  let info = feeds.list().find((f) => f.id === "osv:PyPI")!;
  expect(info.status).toBe("error");
  expect(info.errorCode).toBe("feed.mass_drop");
  expect(info.nextDueAt).toBe(t0 + 5 * 60_000);
  await feeds.update("osv:PyPI", { force: true });
  info = feeds.list().find((f) => f.id === "osv:PyPI")!;
  expect(info.nextDueAt).toBe(t0 + 30 * 60_000);
  core.clock.now += 3 * 180 * 60_000 + 1;
  expect(feeds.list().find((f) => f.id === "osv:PyPI")!.status).toBe("stale");
  const failed = core.db.query<{ n: number }, []>("SELECT count(*) n FROM event WHERE code = 'feed.failed'").get()!.n;
  expect(failed).toBe(2);
});

test("KEV: import, CVE-to-advisory touch, conditional request uses Last-Modified only", async () => {
  net.set(`${OSV_BASE}/npm/all.zip`, { body: zipOf([GHSA_NPM]) });
  await feeds.update("osv:npm");
  const kevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
  const kev = {
    catalogVersion: "2026.11.30",
    count: 3,
    vulnerabilities: [
      { cveID: "CVE-2021-23337", vendorProject: "Lodash", product: "lodash", vulnerabilityName: "Lodash Command Injection", dateAdded: "2026-11-30", dueDate: "2026-12-14", knownRansomwareCampaignUse: "Known", requiredAction: "Apply updates.", notes: "https://example.org" },
      { cveID: "CVE-2021-44228", vendorProject: "Apache", product: "Log4j2", vulnerabilityName: "Log4Shell", dateAdded: "2021-12-10", dueDate: "2021-12-24", knownRansomwareCampaignUse: "Unknown" },
      { cveID: "not-a-cve", vendorProject: "x", product: "y", vulnerabilityName: "z", dateAdded: "2021-12-10" },
    ],
  };
  net.set(kevUrl, { body: JSON.stringify(kev), lastModified: "Mon, 30 Nov 2026 19:44:39 GMT", headers: { etag: '"1d1c39-66183a3f000a8"' } });
  const r = await feeds.update("kev");
  expect(r.outcome).toBe("updated");
  expect(r.records).toBe(2);
  expect(r.touchedAdvisories).toEqual(["GHSA-35jh-r3h4-6jhm"]);
  expect(one<{ ransomware: number; due_date: string }>("SELECT ransomware, due_date FROM kev WHERE cve_id = 'CVE-2021-23337'")).toEqual({ ransomware: 1, due_date: "2026-12-14" });
  const r2 = await feeds.update("kev");
  expect(r2.outcome).toBe("unchanged");
  const last = net.calls.at(-1)!;
  expect(last.headers["if-modified-since"]).toBe("Mon, 30 Nov 2026 19:44:39 GMT");
  expect(last.headers["if-none-match"]).toBeUndefined();
});

test("EPSS: gzip CSV via relative redirect, threshold crossings touch advisories", async () => {
  net.set(`${OSV_BASE}/npm/all.zip`, { body: zipOf([GHSA_NPM]) });
  await feeds.update("osv:npm");
  const body = gz("#model_version:v2026.06.15,score_date:2026-12-01T12:00:22Z\ncve,epss,percentile\nCVE-2021-23337,0.61,0.99\nCVE-1999-0001,0.04753,0.92074\nbad,line,here\nCVE-2021-44228,0.97,1.0\n");
  net.set("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", () => new Response(null, { status: 302, headers: { location: "epss_scores-2026-12-01.csv.gz" } }));
  net.set("https://epss.empiricalsecurity.com/epss_scores-2026-12-01.csv.gz", { body, etag: '"e1"' });
  const r = await feeds.update("epss");
  expect(r.outcome).toBe("updated");
  expect(r.records).toBe(3);
  expect(r.touchedAdvisories).toEqual(["GHSA-35jh-r3h4-6jhm"]);
  expect(one<{ score: number; date: string }>("SELECT score, date FROM epss WHERE cve_id = 'CVE-2021-23337'")).toEqual({ score: 0.61, date: "2026-12-01" });
  expect((await feeds.update("epss")).outcome).toBe("unchanged"); // 304 through the redirect
});

test("EOL: is_eol / is_maintained from dates; recomputeEol follows the calendar", async () => {
  const eol = {
    schema_version: "1.2.1",
    result: [
      {
        name: "nodejs",
        aliases: ["node"],
        label: "Node.js",
        category: "framework",
        links: { html: "https://endoflife.date/nodejs" },
        releases: [
          { name: "22", label: "22 (LTS)", releaseDate: "2024-04-24", isLts: true, isEol: false, eolFrom: "2027-04-30", isMaintained: true, latest: { name: "22.12.0", date: "2026-11-01", link: "https://nodejs.org/x" } },
          { name: "18", label: "18", releaseDate: "2022-04-19", isLts: true, isEol: true, eolFrom: "2025-04-30", isMaintained: false, latest: { name: "18.20.8" } },
        ],
      },
      {
        name: "rhel",
        aliases: [],
        label: "RHEL",
        category: "os",
        links: { html: "https://endoflife.date/rhel" },
        releases: [{ name: "8", releaseDate: "2019-05-07", isLts: false, isEol: false, eolFrom: "2026-12-31", isEoes: false, eoesFrom: "2032-05-31", isMaintained: true, latest: null }],
      },
      { name: "BAD NAME", releases: [] },
    ],
  };
  net.set("https://endoflife.date/api/v1/products/full", { body: JSON.stringify(eol), etag: '"x-ssl"' });
  const r = await feeds.update("eol");
  expect(r.records).toBe(3);
  const row = (p: string, c: string) => one<{ is_eol: number; is_maintained: number; lts: number }>("SELECT is_eol, is_maintained, lts FROM eol WHERE product = ? AND cycle = ?", p, c);
  expect(row("nodejs", "22")).toEqual({ is_eol: 0, is_maintained: 1, lts: 1 });
  expect(row("nodejs", "18")).toEqual({ is_eol: 1, is_maintained: 0, lts: 1 });
  expect(row("rhel", "8")).toEqual({ is_eol: 0, is_maintained: 1, lts: 0 });
  expect(one<{ aliases: string }>("SELECT aliases FROM eol_product WHERE product = 'nodejs'").aliases).toBe('["node"]');
  // 2027-01-15: RHEL 8 past end of standard support but inside extended support.
  expect(recomputeEol(core.db, Date.parse("2027-01-15T00:00:00Z"))).toBe(1);
  expect(row("rhel", "8")).toEqual({ is_eol: 1, is_maintained: 1, lts: 0 });
  expect(recomputeEol(core.db, Date.parse("2028-01-01T00:00:00Z"))).toBe(1); // node 22 now EOL
  expect(row("nodejs", "22")).toEqual({ is_eol: 1, is_maintained: 0, lts: 1 });
  expect(recomputeEol(core.db, Date.parse("2033-01-01T00:00:00Z"))).toBe(1);
  expect(row("rhel", "8")).toEqual({ is_eol: 1, is_maintained: 0, lts: 0 });
  expect((await feeds.update("eol")).outcome).toBe("unchanged");
});

test("CWE: names from the XML catalogue inside a ZIP", async () => {
  const xml = `<?xml version="1.0" encoding="UTF-8"?><Weakness_Catalog Name="CWE" Version="5.0">
<Weaknesses><Weakness ID="79" Name="Improper Neutralization of Input During Web Page Generation (&apos;Cross-site Scripting&apos;)" Abstraction="Base" Status="Stable">
<Description>The product does not neutralize &lt;input&gt; correctly.</Description></Weakness>
<Weakness ID="506" Name="Embedded Malicious Code" Abstraction="Class" Status="Incomplete"><Description>The product contains code that appears to be malicious in nature.</Description></Weakness></Weaknesses>
<Categories><Grouping ID="1019" Name="Validate Inputs" Status="Draft"><Summary>Weaknesses in this category are related to input validation.</Summary></Grouping></Categories></Weakness_Catalog>`;
  net.set("https://cwe.mitre.org/data/xml/cwec_latest.xml.zip", { body: buildZip([{ name: "cwec_v5.0.xml", data: xml }]), lastModified: "Tue, 27 Oct 2026 19:46:06 GMT" });
  const r = await feeds.update("cwe");
  expect(r.records).toBe(3);
  expect(one<{ name: string; description: string }>("SELECT name, description FROM cwe WHERE id = 'CWE-79'")).toEqual({
    name: "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    description: "The product does not neutralize <input> correctly.",
  });
  expect(n("SELECT count(*) n FROM cwe WHERE id = 'CWE-1019'")).toBe(1);
});

test("ensureEcosystems never switches a feed on; Debian and Ubuntu wait for the user", async () => {
  // every clear-licence feed is on from the start, so a scan has nothing to enable
  const cran = feeds.list().find((f) => f.id === "osv:CRAN")!;
  expect(cran.enabled).toBe(true);
  expect(cran.enabledBy).toBe("default");
  // a feed a person switched off stays off, whatever a scan finds
  feeds.setEnabled("osv:CRAN", false, "user");
  const switched = feeds.ensureEcosystems(["cran", "Debian:12", "ubuntu", "npm", "no-such-thing"]);
  expect(switched).toEqual([]);
  expect(feeds.list().find((f) => f.id === "osv:CRAN")!.enabled).toBe(false);
  expect(feeds.list().find((f) => f.id === "osv:Debian")!.enabled).toBe(false);
  const consent = core.db.query<{ data: string }, []>("SELECT data FROM event WHERE code = 'feed.needs_user_consent'").all().map((r) => JSON.parse(r.data).feedId);
  expect(consent.sort()).toEqual(["osv:Debian", "osv:Ubuntu"]);
  expect(() => feeds.setEnabled("osv:Debian", true, "auto")).toThrow("feed.needs_user_consent");
  expect(feeds.setEnabled("osv:Debian", true, "user").enabled).toBe(true);
  expect(() => feeds.setEnabled("osv:Wolfi", true, "user")).toThrow("feed.unknown");
  net.set(`${OSV_BASE}/Debian/all.zip`, { body: zipOf([DEBIAN]) });
  expect((await feeds.update("osv:Debian")).records).toBe(1);
});

test("update never throws: unknown, disabled, network failure", async () => {
  expect((await feeds.update("nope")).errorCode).toBe("feed.unknown");
  expect((await feeds.update("euvd")).outcome).toBe("skipped");
  net.set("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", { status: 503, body: "down" });
  const r = await feeds.update("kev");
  expect(r.outcome).toBe("error");
  expect(r.errorCode).toBe("outbound.http_status");
  expect(feeds.isBusy()).toBe(false);
});

test("updateAll runs due feeds one at a time; concurrent update calls are serialised", async () => {
  // Everything 404s quickly; we only check ordering and the busy flag.
  let maxParallel = 0;
  let current = 0;
  core.bus.on("feed.started", () => {
    current++;
    maxParallel = Math.max(maxParallel, current);
  });
  core.bus.on("feed.finished", () => current--);
  const results: FeedUpdateResult[] = await Promise.all([feeds.update("kev"), feeds.update("eol"), feeds.update("cwe")]);
  expect(results.map((r) => r.feedId)).toEqual(["kev", "eol", "cwe"]);
  expect(maxParallel).toBe(1);
  const all = await feeds.updateAll({ force: true });
  expect(all.length).toBe(feeds.list().filter((f) => f.enabled).length);
  expect(maxParallel).toBe(1);
});

test("cache: info, LRU and age cleanup, orphaned temp files, foreign files untouched", () => {
  const dir = join(core.paths.cache, "feeds");
  mkdirSync(dir, { recursive: true });
  const old = new Date(Date.now() - 40 * 86_400_000);
  const write = (name: string, bytes: number, mtime?: Date) => {
    writeFileSync(join(dir, name), new Uint8Array(bytes));
    if (mtime) utimesSync(join(dir, name), mtime, mtime);
  };
  write("osv_npm.zip", 1000);
  write("kev.json", 10, old); // too old
  write("eol.json.tmp-123-abcdef01", 5, new Date(Date.now() - 2 * 3_600_000)); // orphan
  write("cwe.xml.zip.tmp-123-abcdef02", 5); // fresh temp: kept
  write("notes.txt", 3, old); // not ours
  const info = feeds.cacheInfo();
  expect(info.files).toBe(4);
  expect(info.dir).toBe(dir);
  const c = feeds.cleanCache();
  expect(c.removedFiles).toBe(2);
  expect(readdirSync(dir).sort()).toEqual(["cwe.xml.zip.tmp-123-abcdef02", "notes.txt", "osv_npm.zip"]);
  const all = feeds.cleanCache({ all: true });
  expect(all.removedFiles).toBe(1);
  expect(existsSync(join(dir, "notes.txt"))).toBe(true);
});

test("cache: size limit evicts least recently used first", () => {
  core.cleanup();
  core = makeCore({ "cache.maxMb": 1 });
  feeds = createFeeds(core, { outbound: createOutbound({ db: core.db, hostsFor, allHosts, transport: net.transport }) });
  const dir = join(core.paths.cache, "feeds");
  mkdirSync(dir, { recursive: true });
  const now = Date.now();
  for (const [i, name] of ["a.zip", "b.zip", "c.zip"].entries()) {
    writeFileSync(join(dir, name), new Uint8Array(500_000));
    const t = new Date(now - (3 - i) * 60_000);
    utimesSync(join(dir, name), t, t);
  }
  feeds.cleanCache();
  expect(readdirSync(dir).sort()).toEqual(["c.zip"]);
});

test("scheduler starts and stops cleanly, respects feeds.autoUpdate", async () => {
  core.cleanup();
  core = makeCore({ "feeds.autoUpdate": false });
  feeds = createFeeds(core, { outbound: createOutbound({ db: core.db, hostsFor, allHosts, transport: net.transport }) });
  feeds.startScheduler();
  feeds.startScheduler(); // idempotent
  feeds.stopScheduler();
  feeds.stopScheduler();
  expect(feeds.isBusy()).toBe(false);
  expect(net.calls.length).toBe(0);
});
