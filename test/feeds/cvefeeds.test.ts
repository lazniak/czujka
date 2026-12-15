// Optional CVE-level feeds: NVD JSON 2.0 data feeds and CVE List V5 releases. Small fixtures, fake network.
// Off by default, whole files only, integrity checks, shrink guard, undo snapshots of cve_info and cve_cpe.

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { appendFileSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { isOwnFeedFile } from "../../src/core/cache-layout.ts";
import type { FeedsModule } from "../../src/core/contracts.ts";
import { CVELIST_API, CVELIST_DOWNLOAD, parseCveRecord, parseRelease } from "../../src/feeds/cvelist.ts";
import { createFeeds } from "../../src/feeds/index.ts";
import { JsonArrayStream } from "../../src/feeds/jsonstream.ts";
import { NVD_BASE, NVD_PACE, nvdPartOf, parseNvdItem, parseNvdMeta } from "../../src/feeds/nvd.ts";
import { createOutbound } from "../../src/feeds/outbound.ts";
import { allHosts, hostsFor } from "../../src/feeds/sources.ts";
import { buildZip, FakeNet, makeCore } from "./helpers.ts";

let core: ReturnType<typeof makeCore>;
let net: FakeNet;
let feeds: FeedsModule;

beforeEach(() => {
  core = makeCore({}, "czujka.db");
  net = new FakeNet();
  feeds = createFeeds(core, { outbound: createOutbound({ db: core.db, hostsFor, allHosts, transport: net.transport }) });
  NVD_PACE.gapMs = 0;
});
afterEach(() => {
  feeds.stopScheduler();
  core.cleanup();
  NVD_PACE.gapMs = 6_000;
});

const sha = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const count = (feedId: string) => core.db.query<{ n: number }, [string]>("SELECT count(*) AS n FROM cve_info WHERE feed_id = ?").get(feedId)!.n;
const row = (cve: string, feedId: string) => core.db.query<Record<string, unknown>, [string, string]>("SELECT * FROM cve_info WHERE cve_id = ? AND feed_id = ?").get(cve, feedId);
const cpes = (cve: string) => core.db.query<Record<string, unknown>, [string]>("SELECT vendor, product, version, start_incl, start_excl, end_incl, end_excl FROM cve_cpe WHERE cve_id = ? ORDER BY id").all(cve);

// ---------------------------------------------------------------- NVD fixtures

interface NvdOpts {
  score?: number | null;
  v4?: number;
  status?: string;
  cwe?: string;
  mod?: string;
  cpe?: unknown[];
}
function nvdItem(id: string, o: NvdOpts = {}): unknown {
  const metrics: Record<string, unknown> = {};
  if (o.score !== null) {
    metrics.cvssMetricV31 = [
      { source: "cna@example.org", type: "Secondary", cvssData: { version: "3.1", vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", baseScore: 5.3 } },
      { source: "nvd@nist.gov", type: "Primary", cvssData: { version: "3.1", vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", baseScore: o.score ?? 9.8 } },
    ];
  }
  if (o.v4 !== undefined) metrics.cvssMetricV40 = [{ source: "cna@example.org", type: "Secondary", cvssData: { version: "4.0", vectorString: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", baseScore: o.v4 } }];
  return {
    cve: {
      id,
      sourceIdentifier: "cna@example.org",
      vulnStatus: o.status ?? "Analyzed",
      published: "2025-01-02T03:04:05.000",
      lastModified: o.mod ?? "2025-02-02T03:04:05.000",
      descriptions: [
        { lang: "es", value: "Texto." },
        { lang: "en", value: `Bug in ${id}. More text follows here.` },
      ],
      metrics,
      weaknesses: [{ source: "nvd@nist.gov", type: "Primary", description: [{ lang: "en", value: o.cwe ?? "CWE-79" }, { lang: "en", value: "NVD-CWE-noinfo" }] }],
      configurations: o.cpe ? [{ nodes: [{ operator: "OR", negate: false, cpeMatch: o.cpe }] }] : [],
      references: [{ url: "https://example.org/x" }],
    },
  };
}
const nvdJson = (items: unknown[], total = items.length) =>
  JSON.stringify({ resultsPerPage: items.length, startIndex: 0, totalResults: total, format: "NVD_CVE", version: "2.0", timestamp: "2026-12-02T10:00:00.000", vulnerabilities: items });

/** Serves <name>.json.gz and its .meta (sha256 of the JSON, upper case like NVD). */
function serveNvd(name: string, json: string, o: { badSha?: boolean; gzSha?: boolean } = {}): void {
  const body = gzipSync(Buffer.from(json));
  const hash = o.badSha ? "0".repeat(64) : o.gzSha ? sha(body) : sha(json);
  net.set(`${NVD_BASE}/${name}.meta`, { body: `lastModifiedDate:2026-12-02T05:00:01-05:00\r\nsize:${Buffer.byteLength(json)}\r\nzipSize:1\r\ngzSize:${body.length}\r\nsha256:${hash.toUpperCase()}\r\n` });
  net.set(`${NVD_BASE}/${name}.json.gz`, { body, etag: `"${hash.slice(0, 8)}"` });
}
/** Every year file 2002..2026 (empty unless given) and the modified feed. */
function serveYears(years: Record<number, unknown[]>, modified: unknown[] = []): void {
  for (let y = 2002; y <= 2026; y++) serveNvd(`nvdcve-2.0-${y}`, nvdJson(years[y] ?? []));
  serveNvd("nvdcve-2.0-modified", nvdJson(modified));
}
const NGINX = [
  { vulnerable: true, criteria: "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", versionStartIncluding: "1.20.0", versionEndExcluding: "1.25.3", matchCriteriaId: "X" },
  { vulnerable: true, criteria: "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*", matchCriteriaId: "Y" },
  { vulnerable: false, criteria: "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", matchCriteriaId: "Z" },
  { vulnerable: true, criteria: "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", matchCriteriaId: "W" },
];
const nvdCalls = () => net.calls.filter((c) => c.url.startsWith("https://nvd.nist.gov/"));

describe("disabled by default", () => {
  test("both feeds are registered, off, never auto-enabled, and do not touch the network", async () => {
    const list = feeds.list();
    for (const id of ["nvd", "cvelist"]) {
      const f = list.find((x) => x.id === id)!;
      expect(f).toBeDefined();
      expect(f.enabled).toBe(false);
    }
    const r = await feeds.update("nvd");
    expect(r).toMatchObject({ outcome: "skipped", errorCode: "feed.disabled" });
    await feeds.update("cvelist");
    expect(net.calls).toHaveLength(0);
    expect(() => feeds.setEnabled("nvd", true, "auto")).toThrow();
    expect(hostsFor("nvd")).toEqual(["nvd.nist.gov"]);
    expect(hostsFor("cve")).toContain("api.github.com");
  });

  test("every cache file of these feeds is one of Czujka's own entries (U-11)", () => {
    const names = ["nvdcve-2.0-2002.json.gz", "nvdcve-2.0-2026.json.gz", "nvdcve-2.0-modified.json.gz", "cvelist-baseline.zip", "cvelist-baseline-inner.zip", "cvelist-delta.zip", "cvelist-delta-prev.zip", "cvelist-delta-prev-inner.zip"];
    for (const n of names) expect(isOwnFeedFile(n)).toBe(true);
  });
});

describe("NVD JSON 2.0 feeds", () => {
  test("import: scores, CWE, CPE ranges; the modified feed wins; a later run fetches only the modified .meta", async () => {
    serveYears(
      { 2002: [nvdItem("CVE-1999-0001", { score: 5 })], 2024: [nvdItem("CVE-2024-1111", { cpe: NGINX })], 2026: [nvdItem("CVE-2026-0001", { score: null, v4: 8.7, cwe: "CWE-22" })] },
      [nvdItem("CVE-2024-1111", { score: 7.5, mod: "2026-12-01T00:00:00.000", cpe: NGINX })],
    );
    feeds.setEnabled("nvd", true, "user");
    const r = await feeds.update("nvd");
    expect(r.errorDetail ?? r.outcome).toBe("updated");
    expect(r.records).toBe(3);
    expect(count("nvd")).toBe(3);
    expect(row("CVE-2024-1111", "nvd")).toMatchObject({ state: "Analyzed", cvss3_score: 7.5, cvss3_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cwe: '["CWE-79"]', summary: "Bug in CVE-2024-1111." });
    expect(row("CVE-2024-1111", "nvd")!.modified).toBe(Date.parse("2026-12-01T00:00:00Z"));
    expect(row("CVE-2026-0001", "nvd")).toMatchObject({ cvss3_score: null, cvss4_score: 8.7, cwe: '["CWE-22"]' });
    expect(cpes("CVE-2024-1111")).toEqual([
      { vendor: "f5", product: "nginx", version: null, start_incl: "1.20.0", start_excl: null, end_incl: null, end_excl: "1.25.3" },
      { vendor: "f5", product: "nginx", version: "1.18.0", start_incl: null, start_excl: null, end_incl: null, end_excl: null },
    ]);
    // 25 year files + modified, each .meta and .json.gz; nothing else, no query strings
    expect(nvdCalls()).toHaveLength(52);
    expect(nvdCalls().every((c) => !c.url.includes("?"))).toBe(true);
    // the cache copies are gone
    expect(core.db.query("SELECT count(*) AS n FROM cve_cpe").get()).toEqual({ n: 2 });

    net.calls.length = 0;
    core.clock.now += 6 * 3_600_000;
    const again = await feeds.update("nvd");
    expect(again.errorDetail ?? again.outcome).toBe("unchanged");
    expect(net.calls.map((c) => c.url)).toEqual([`${NVD_BASE}/nvdcve-2.0-modified.meta`]);

    // a new modified feed: only it is downloaded
    net.calls.length = 0;
    core.clock.now += 6 * 3_600_000;
    serveNvd("nvdcve-2.0-modified", nvdJson([nvdItem("CVE-2024-1111", { score: 4.0, cpe: NGINX }), nvdItem("CVE-2026-0002")]));
    const third = await feeds.update("nvd");
    expect(third.errorDetail ?? third.outcome).toBe("updated");
    expect(net.calls).toHaveLength(2);
    expect(row("CVE-2024-1111", "nvd")!.cvss3_score).toBe(4);
    expect(count("nvd")).toBe(4);
  });

  test("a .meta hash that does not match the file fails before any row is written", async () => {
    serveYears({ 2025: [nvdItem("CVE-2025-0001")] });
    serveNvd("nvdcve-2.0-2025", nvdJson([nvdItem("CVE-2025-0001")]), { badSha: true });
    feeds.setEnabled("nvd", true, "user");
    const r = await feeds.update("nvd");
    expect(r.errorCode).toBe("feed.hash_mismatch");
    expect(count("nvd")).toBe(0);
  });

  test("the hash of the .gz file is accepted too; totalResults must match", async () => {
    serveYears({});
    serveNvd("nvdcve-2.0-2025", nvdJson([nvdItem("CVE-2025-0001")]), { gzSha: true });
    feeds.setEnabled("nvd", true, "user");
    expect((await feeds.update("nvd")).errorDetail ?? "ok").toBe("ok");
    expect(count("nvd")).toBe(1);

    serveNvd("nvdcve-2.0-2025", nvdJson([nvdItem("CVE-2025-0001"), nvdItem("CVE-2025-0002")], 5));
    const r = await feeds.update("nvd", { force: true });
    expect(r.errorCode).toBe("feed.bad_format");
  });

  test("shrink guard: a year file that lost most CVEs is refused, --accept-shrink takes it", async () => {
    const many = Array.from({ length: 20 }, (_, i) => nvdItem(`CVE-2025-${String(1000 + i)}`));
    serveYears({ 2025: many });
    feeds.setEnabled("nvd", true, "user");
    expect((await feeds.update("nvd")).records).toBe(20);
    serveNvd("nvdcve-2.0-2025", nvdJson(many.slice(0, 5)));
    const r = await feeds.update("nvd", { force: true });
    expect(r.errorCode).toBe("feed.mass_drop");
    expect(count("nvd")).toBe(20);
    const ok = await feeds.update("nvd", { force: true, acceptShrink: true, actor: "cli" });
    expect(ok.errorDetail ?? ok.outcome).toBe("updated");
    expect(count("nvd")).toBe(5);
  });

  test("a full sweep removes only CVEs of re-read year files that no file carries", async () => {
    serveYears({ 2024: [nvdItem("CVE-2024-0001"), nvdItem("CVE-2024-0002")], 2025: [nvdItem("CVE-2025-0001")] }, [nvdItem("CVE-2024-0009")]);
    feeds.setEnabled("nvd", true, "user");
    await feeds.update("nvd");
    expect(count("nvd")).toBe(4);
    // 2024 changes (0002 gone); 2025 unchanged and skipped; 0009 still in the modified feed
    serveNvd("nvdcve-2.0-2024", nvdJson([nvdItem("CVE-2024-0001", { score: 6 })]));
    core.clock.now += 8 * 86_400_000;
    const r = await feeds.update("nvd");
    expect(r.errorDetail ?? r.outcome).toBe("updated");
    expect(row("CVE-2024-0002", "nvd")).toBeNull();
    expect(row("CVE-2024-0009", "nvd")).not.toBeNull();
    expect(row("CVE-2025-0001", "nvd")).not.toBeNull();
    expect(nvdPartOf("CVE-1999-0001")).toBe("2002");
  });

  test("parsers: meta, items without usable data, rejected records", () => {
    expect(parseNvdMeta("sha256:" + "AB".repeat(32) + "\r\ngzSize:12\r\n")).toMatchObject({ sha256: "ab".repeat(32), gzSize: 12, size: null });
    expect(() => parseNvdMeta("size:1\n")).toThrow();
    expect(parseNvdItem({ cve: { id: "nope" } })).toBeNull();
    expect(parseNvdItem({})).toBeNull();
    const rej = parseNvdItem({ cve: { id: "CVE-2020-0001", vulnStatus: "Rejected", descriptions: [{ lang: "en", value: "Rejected reason: duplicate." }] } })!;
    expect(rej).toMatchObject({ state: "Rejected", cvss3Score: null, cwe: [], cpes: [] });
    // vector shape is checked; a bad one is dropped
    const bad = parseNvdItem({ cve: { id: "CVE-2020-0002", metrics: { cvssMetricV31: [{ type: "Primary", cvssData: { baseScore: 11, vectorString: "<script>" } }] } } })!;
    expect(bad.cvss3Score).toBeNull();
    expect(bad.cvss3Vector).toBeNull();
  });

  test("event loop stays responsive while a large file is imported", async () => {
    const big = Array.from({ length: 30_000 }, (_, i) => nvdItem(`CVE-2025-${String(10_000 + i)}`, { cpe: NGINX }));
    serveYears({ 2025: big });
    feeds.setEnabled("nvd", true, "user");
    let last = performance.now();
    let gap = 0;
    const t = setInterval(() => {
      const now = performance.now();
      gap = Math.max(gap, now - last);
      last = now;
    }, 1);
    const t0 = performance.now();
    try {
      const r = await feeds.update("nvd");
      expect(r.errorDetail ?? r.records).toBe(30_000);
    } finally {
      clearInterval(t);
    }
    const total = performance.now() - t0;
    console.log(`nvd 30k records + 60k cpe rows: ${total.toFixed(0)} ms, longest event loop gap ${gap.toFixed(0)} ms`);
    expect(gap).toBeLessThan(Math.max(250, total / 8));
    expect(core.db.query("SELECT count(*) AS n FROM cve_cpe").get()).toEqual({ n: 60_000 });
  }, 60_000);

  test("V-18: a cache file written in place during the import stops it (feed.cache_tampered)", async () => {
    const big = Array.from({ length: 30_000 }, (_, i) => nvdItem(`CVE-2025-${String(10_000 + i)}`, { cpe: NGINX }));
    serveYears({ 2025: big });
    feeds.setEnabled("nvd", true, "user");
    const file = join(core.paths.cache, "feeds", "nvdcve-2.0-2025.json.gz");
    let wrote = false;
    // once the import stores rows, the same account appends to the file it reads
    const t = setInterval(() => {
      if (wrote || count("nvd") === 0) return;
      try {
        appendFileSync(file, Buffer.from([0]));
        wrote = true;
      } catch {
        // not there yet
      }
    }, 1);
    try {
      const r = await feeds.update("nvd");
      expect(wrote).toBe(true);
      expect(r.errorCode).toBe("feed.cache_tampered");
    } finally {
      clearInterval(t);
    }
  }, 60_000);
});

// ---------------------------------------------------------------- CVE List V5

function cveRecord(id: string, o: { state?: string; score?: number; adpScore?: number; cwe?: string; adpCwe?: string; v4?: number } = {}): unknown {
  const metrics: unknown[] = [];
  if (o.score !== undefined) metrics.push({ format: "CVSS", cvssV3_1: { version: "3.1", baseScore: o.score, vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", baseSeverity: "HIGH" } });
  if (o.v4 !== undefined) metrics.push({ cvssV4_0: { version: "4.0", baseScore: o.v4, vectorString: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N" } });
  const state = o.state ?? "PUBLISHED";
  return {
    dataType: "CVE_RECORD",
    dataVersion: "5.1",
    cveMetadata: { cveId: id, assignerShortName: "example", state, datePublished: "2025-03-01T10:00:00.000Z", dateUpdated: "2026-11-30T10:00:00.000Z" },
    containers: {
      cna:
        state === "REJECTED"
          ? { rejectedReasons: [{ lang: "en", value: "This candidate was withdrawn. Not a vulnerability." }] }
          : {
              descriptions: [{ lang: "en", value: `Issue ${id} in a product. Second sentence.` }],
              metrics,
              problemTypes: o.cwe ? [{ descriptions: [{ type: "CWE", cweId: o.cwe, lang: "en", description: "x" }] }] : [],
            },
      adp:
        o.adpScore !== undefined || o.adpCwe
          ? [{ providerMetadata: { shortName: "CISA-ADP" }, metrics: o.adpScore !== undefined ? [{ cvssV3_1: { baseScore: o.adpScore, vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } }] : [], problemTypes: o.adpCwe ? [{ descriptions: [{ type: "CWE", cweId: o.adpCwe }] }] : [] }]
          : undefined,
    },
  };
}
const recFile = (r: any) => ({ name: `cves/${r.cveMetadata.cveId.slice(4, 8)}/1xxx/${r.cveMetadata.cveId}.json`, data: JSON.stringify(r) });

interface Asset {
  name: string;
  body: Buffer;
  digest?: string;
}
function release(tag: string, assets: Asset[]): void {
  net.set(`${CVELIST_API}/latest`, { body: JSON.stringify(releaseJson(tag, assets)), etag: `"${tag}"` });
  serveAssets(tag, assets);
}
function releaseJson(tag: string, assets: Asset[]) {
  return {
    tag_name: tag,
    name: tag,
    assets: assets.map((a) => ({ name: a.name, size: a.body.length, digest: a.digest ?? `sha256:${sha(a.body)}`, browser_download_url: `${CVELIST_DOWNLOAD}/${tag}/${a.name}` })),
  };
}
function serveAssets(tag: string, assets: Asset[]): void {
  for (const a of assets) net.set(`${CVELIST_DOWNLOAD}/${tag}/${a.name}`, { body: a.body });
}
const baseline = (day: string, recs: unknown[]): Asset => ({ name: `${day}_all_CVEs_at_midnight.zip.zip`, body: buildZip([{ name: "cves.zip", data: buildZip(recs.map(recFile)), method: 0 }]) });
const delta = (day: string, hour: string, recs: unknown[]): Asset => ({ name: `${day}_delta_CVEs_at_${hour}00Z.zip`, body: buildZip(recs.map(recFile)) });

describe("CVE List V5", () => {
  test("baseline (zip in a zip) + hourly delta; same tag is unchanged; CNA score before ADP", async () => {
    const day = "2026-12-02";
    release(`cve_${day}_1100Z`, [
      baseline(day, [cveRecord("CVE-2024-0001", { score: 8.1, adpScore: 9.9, cwe: "CWE-89" }), cveRecord("CVE-2024-0002", { adpScore: 6.5, adpCwe: "CWE-20" }), cveRecord("CVE-2024-0003", { state: "REJECTED" })]),
      delta(day, "11", [cveRecord("CVE-2024-0002", { score: 7.2, adpCwe: "CWE-20" }), cveRecord("CVE-2026-1000", { v4: 9.3 })]),
    ]);
    feeds.setEnabled("cvelist", true, "user");
    const r = await feeds.update("cvelist");
    expect(r.errorDetail ?? r.outcome).toBe("updated");
    expect(count("cvelist")).toBe(4);
    expect(row("CVE-2024-0001", "cvelist")).toMatchObject({ state: "PUBLISHED", cvss3_score: 8.1, cwe: '["CWE-89"]', summary: "Issue CVE-2024-0001 in a product." });
    expect(row("CVE-2024-0002", "cvelist")).toMatchObject({ cvss3_score: 7.2, cwe: '["CWE-20"]' });
    expect(row("CVE-2024-0003", "cvelist")).toMatchObject({ state: "REJECTED", summary: "This candidate was withdrawn." });
    expect(row("CVE-2026-1000", "cvelist")).toMatchObject({ cvss3_score: null, cvss4_score: 9.3 });
    expect(core.db.query("SELECT count(*) AS n FROM cve_cpe").get()).toEqual({ n: 0 });
    expect(net.calls.every((c) => allHosts().includes(new URL(c.url).hostname))).toBe(true);

    net.calls.length = 0;
    const again = await feeds.update("cvelist");
    expect(again.errorDetail ?? again.outcome).toBe("unchanged");
    expect(net.calls).toHaveLength(1);
    expect(net.calls[0]!.headers["if-none-match"]).toBe(`"cve_${day}_1100Z"`);
  });

  test("next day: the 23:00Z delta of the previous day first, then the newest; a gap rebaselines", async () => {
    release("cve_2026-12-02_1100Z", [baseline("2026-12-02", [cveRecord("CVE-2024-0001", { score: 5 })]), delta("2026-12-02", "11", [])]);
    feeds.setEnabled("cvelist", true, "user");
    await feeds.update("cvelist");
    const prev = [baseline("2026-12-02", []), delta("2026-12-02", "23", [cveRecord("CVE-2024-0001", { score: 6 }), cveRecord("CVE-2025-0001", { score: 3 })])];
    net.set(`${CVELIST_API}/tags/cve_2026-12-02_2300Z`, { body: JSON.stringify(releaseJson("cve_2026-12-02_2300Z", prev)) });
    serveAssets("cve_2026-12-02_2300Z", prev);
    release("cve_2026-12-03_0100Z", [baseline("2026-12-03", [cveRecord("CVE-2024-0001", { score: 6 })]), delta("2026-12-03", "01", [cveRecord("CVE-2026-0005", { score: 9 })])]);
    core.clock.now += 14 * 3_600_000;
    net.calls.length = 0;
    const r = await feeds.update("cvelist");
    expect(r.errorDetail ?? r.outcome).toBe("updated");
    expect(net.calls.map((c) => new URL(c.url).pathname.split("/").pop())).toEqual(["latest", "cve_2026-12-02_2300Z", "2026-12-02_delta_CVEs_at_2300Z.zip", "2026-12-03_delta_CVEs_at_0100Z.zip"]);
    expect(row("CVE-2024-0001", "cvelist")!.cvss3_score).toBe(6);
    expect(count("cvelist")).toBe(3);

    // three days later: the baseline again (removes what the list no longer has)
    release("cve_2026-12-06_0100Z", [baseline("2026-12-06", [cveRecord("CVE-2024-0001", { score: 6 }), cveRecord("CVE-2025-0001", { score: 3 })]), delta("2026-12-06", "01", [])]);
    core.clock.now += 3 * 86_400_000;
    const b = await feeds.update("cvelist");
    expect(b.errorDetail ?? b.outcome).toBe("updated");
    expect(row("CVE-2026-0005", "cvelist")).toBeNull();
    expect(count("cvelist")).toBe(2);
  });

  test("a digest that does not match the asset fails; nothing is written", async () => {
    const a = baseline("2026-12-02", [cveRecord("CVE-2024-0001", { score: 5 })]);
    release("cve_2026-12-02_1100Z", [{ ...a, digest: `sha256:${"0".repeat(64)}` }]);
    feeds.setEnabled("cvelist", true, "user");
    const r = await feeds.update("cvelist");
    expect(r.errorCode).toBe("feed.hash_mismatch");
    expect(count("cvelist")).toBe(0);
  });

  test("records filed under another id and broken JSON count as invalid; too many fail the run", async () => {
    const good = Array.from({ length: 8 }, (_, i) => recFile(cveRecord(`CVE-2025-${1000 + i}`, { score: 5 })));
    const moved = { name: "cves/2025/1xxx/CVE-2025-9999.json", data: JSON.stringify(cveRecord("CVE-2025-0001")) };
    const broken = { name: "cves/2025/1xxx/CVE-2025-8888.json", data: "{" };
    release("cve_2026-12-02_1100Z", [{ name: "2026-12-02_all_CVEs_at_midnight.zip.zip", body: buildZip([{ name: "x.zip", data: buildZip([...good, moved, broken]) }]) }]);
    feeds.setEnabled("cvelist", true, "user");
    const r = await feeds.update("cvelist");
    expect(r.errorDetail ?? r.outcome).toBe("updated");
    expect(count("cvelist")).toBe(8);
    expect(row("CVE-2025-0001", "cvelist")).toBeNull();

    release("cve_2026-12-02_1200Z", [{ name: "2026-12-02_all_CVEs_at_midnight.zip.zip", body: buildZip([{ name: "x.zip", data: buildZip([good[0]!, moved, broken]) }]) }]);
    const bad = await feeds.update("cvelist", { force: true });
    expect(bad.errorCode).toBe("feed.invalid_records");
  });

  test("parsers: release JSON and records", () => {
    expect(() => parseRelease({ tag_name: "v1", assets: [] })).toThrow();
    const rel = parseRelease({ tag_name: "cve_2026-12-02_0900Z", assets: [{ name: "2026-12-02_delta_CVEs_at_0900Z.zip", size: 10, browser_download_url: "https://evil.example/x" }, { name: "other.txt", size: 3 }] });
    expect(rel).toMatchObject({ day: "2026-12-02", hour: 9, baseline: null });
    // the download URL is built from tag and name, never taken from the JSON
    expect(rel.delta!.url).toBe(`${CVELIST_DOWNLOAD}/cve_2026-12-02_0900Z/2026-12-02_delta_CVEs_at_0900Z.zip`);
    expect(rel.delta!.sha256).toBeNull();
    expect(parseCveRecord({ cveMetadata: { cveId: "CVE-2025-1", state: "PUBLISHED" } })).toBeNull();
    expect(parseCveRecord({ cveMetadata: { cveId: "CVE-2025-0001", state: "RESERVED" } })).toBeNull();
  });
});

// ---------------------------------------------------------------- cache folder outside the data folder (U-11)

describe("guarded cache folder", () => {
  let outside: string;
  let cacheDir: string;
  let verdict: { ok: boolean; insecure: string[] };
  let inspected: number;
  beforeEach(() => {
    feeds.stopScheduler();
    outside = realpathSync.native(mkdtempSync(join(tmpdir(), "czujka-cveguard-")));
    cacheDir = join(outside, "cache");
    mkdirSync(cacheDir, { recursive: true });
    const base = core.setting;
    core.setting = ((k: string) => (k === "cache.dir" ? cacheDir : base(k as never))) as typeof core.setting;
    verdict = { ok: true, insecure: [] };
    inspected = 0;
    feeds = createFeeds(core, {
      outbound: createOutbound({ db: core.db, hostsFor, allHosts, transport: net.transport }),
      verifyCache: async () => {
        inspected++;
        return verdict;
      },
    });
  });
  afterEach(() => rmSync(outside, { recursive: true, force: true }));
  const foreign = () => core.db.query("SELECT count(*) AS n FROM event WHERE code IN ('daemon.cache_foreign', 'daemon.cache_insecure')").get();

  test("NVD and CVE List downloads and the extracted inner archive go through the guard and count as our own", async () => {
    serveYears({ 2025: [nvdItem("CVE-2025-0001")] });
    release("cve_2026-12-02_1100Z", [baseline("2026-12-02", [cveRecord("CVE-2024-0001", { score: 5 })]), delta("2026-12-02", "11", [cveRecord("CVE-2024-0002", { score: 6 })])]);
    feeds.setEnabled("nvd", true, "user");
    feeds.setEnabled("cvelist", true, "user");
    expect((await feeds.update("nvd")).errorDetail ?? "ok").toBe("ok");
    expect((await feeds.update("cvelist")).errorDetail ?? "ok").toBe("ok");
    expect(count("nvd")).toBe(1);
    expect(count("cvelist")).toBe(2);
    const once = inspected;
    expect(once).toBeGreaterThan(0);
    // our own writes (26 NVD files, three release assets, one extracted archive) never look like a change
    await feeds.update("cvelist", { force: true });
    expect(inspected).toBe(once);
    expect(foreign()).toEqual({ n: 0 });
    expect(readdirSync(join(cacheDir, "feeds")).filter((n) => !isOwnFeedFile(n))).toEqual([]);
  });

  test("a change in the folder before the asset download stops the run: the asset is never requested", async () => {
    release("cve_2026-12-02_1100Z", [baseline("2026-12-02", [cveRecord("CVE-2024-0001", { score: 5 })])]);
    feeds.setEnabled("cvelist", true, "user");
    expect((await feeds.update("cvelist")).errorDetail ?? "ok").toBe("ok");
    const json = JSON.stringify(releaseJson("cve_2026-12-02_1200Z", [baseline("2026-12-02", [])]));
    net.set(`${CVELIST_API}/latest`, () => {
      writeFileSync(join(cacheDir, "planted.txt"), "x");
      verdict = { ok: false, insecure: [`${cacheDir} (writable by S-1-1-0)`] };
      return new Response(json, { status: 200 });
    });
    net.calls.length = 0;
    const r = await feeds.update("cvelist", { force: true });
    expect(r.errorCode).toBe("feed.cache_insecure");
    expect(net.calls.map((c) => new URL(c.url).hostname)).toEqual(["api.github.com"]);
    expect(count("cvelist")).toBe(1);
  });
});

// ---------------------------------------------------------------- undo snapshots

describe("undo snapshots cover cve_info and cve_cpe", () => {
  test("rollback restores the CVE tables exactly", async () => {
    serveYears({ 2024: [nvdItem("CVE-2024-1111", { cpe: NGINX }), nvdItem("CVE-2024-2222")] });
    feeds.setEnabled("nvd", true, "user");
    await feeds.update("nvd");
    const dump = () => ({
      info: core.db.query("SELECT * FROM cve_info ORDER BY cve_id, feed_id").all(),
      cpe: core.db.query("SELECT * FROM cve_cpe ORDER BY id").all(),
    });
    const before = dump();
    serveNvd("nvdcve-2.0-modified", nvdJson([nvdItem("CVE-2024-1111", { score: 3.1, cpe: NGINX.slice(1, 2) }), nvdItem("CVE-2026-7777")]));
    core.clock.now += 3_600_000;
    const r = await feeds.update("nvd");
    expect(r.errorDetail ?? r.outcome).toBe("updated");
    expect(dump()).not.toEqual(before);
    expect(feeds.snapshots().items).toHaveLength(1);
    await feeds.rollback({ actor: "cli" });
    expect(dump()).toEqual(before);
  });
});

// ---------------------------------------------------------------- streaming JSON reader

describe("JsonArrayStream", () => {
  const doc = JSON.stringify({ a: 1, s: 'x"]}[{', vulnerabilities: [{ id: 1, t: "a]b}c\\\"" }, { id: 2, n: [1, { x: "[" }] }], totalResults: 2 });
  test("same records and header at every split point", () => {
    for (let cut = 0; cut <= doc.length; cut += 3) {
      const got: unknown[] = [];
      const s = new JsonArrayStream("vulnerabilities", (j) => got.push(JSON.parse(j)));
      s.push(doc.slice(0, cut));
      s.push(doc.slice(cut));
      const head = s.finish();
      expect(got).toEqual([{ id: 1, t: 'a]b}c\\"' }, { id: 2, n: [1, { x: "[" }] }]);
      expect(head).toMatchObject({ a: 1, totalResults: 2, vulnerabilities: [] });
    }
  });
  test("rejects non-objects, oversized records and truncated text", () => {
    expect(() => new JsonArrayStream("v", () => {}).push('{"v":[1]}')).toThrow();
    expect(() => new JsonArrayStream("v", () => {}).push('{"v":["x"]}')).toThrow();
    expect(() => new JsonArrayStream("v", () => {}, { maxItemChars: 10, maxOutsideChars: 100 }).push('{"v":[{"a":"0123456789"}]}')).toThrow();
    const t = new JsonArrayStream("v", () => {});
    t.push('{"v":[{"a":1}');
    expect(() => t.finish()).toThrow();
  });
});

// ---------------------------------------------------------------- a failed file writes nothing (fifth review, 6.5)

describe("a file that fails its checks leaves no rows behind", () => {
  const goodItems = (n: number) => Array.from({ length: n }, (_, i) => nvdItem(`CVE-2025-${String(2000 + i)}`));
  const badItems = (n: number) => Array.from({ length: n }, () => ({ cve: { id: "not-a-cve" } }));

  test("NVD: more than 30% invalid records fail the file before any valid row is stored", async () => {
    serveYears({});
    serveNvd("nvdcve-2.0-2025", nvdJson([...goodItems(6), ...badItems(4)]));
    feeds.setEnabled("nvd", true, "user");
    const r = await feeds.update("nvd");
    expect(r.errorCode).toBe("feed.invalid_records");
    expect(count("nvd")).toBe(0);
    expect(row("CVE-2025-2000", "nvd")).toBeNull();
  });

  test("NVD: the same for the modified feed, and rows already stored are not changed", async () => {
    serveYears({ 2025: [nvdItem("CVE-2025-0001", { score: 5 })] });
    feeds.setEnabled("nvd", true, "user");
    expect((await feeds.update("nvd")).errorDetail ?? "ok").toBe("ok");
    serveNvd("nvdcve-2.0-modified", nvdJson([nvdItem("CVE-2025-0001", { score: 9 }), ...goodItems(3), ...badItems(5)]));
    core.clock.now += 6 * 3_600_000;
    const r = await feeds.update("nvd");
    expect(r.errorCode).toBe("feed.invalid_records");
    expect(count("nvd")).toBe(1);
    expect(row("CVE-2025-0001", "nvd")!.cvss3_score).toBe(5);
  });

  test("NVD: a totalResults that does not match writes nothing either", async () => {
    serveYears({});
    serveNvd("nvdcve-2.0-2025", nvdJson(goodItems(3), 9));
    feeds.setEnabled("nvd", true, "user");
    const r = await feeds.update("nvd");
    expect(r.errorCode).toBe("feed.bad_format");
    expect(count("nvd")).toBe(0);
  });

  test("NVD: a file under the limit is imported with its valid rows", async () => {
    serveYears({});
    serveNvd("nvdcve-2.0-2025", nvdJson([...goodItems(8), ...badItems(2)]));
    feeds.setEnabled("nvd", true, "user");
    const r = await feeds.update("nvd");
    expect(r.errorDetail ?? r.outcome).toBe("updated");
    expect(count("nvd")).toBe(8);
  });

  test("CVE List: more than 30% invalid records fail the archive before any valid row is stored", async () => {
    const good = Array.from({ length: 4 }, (_, i) => recFile(cveRecord(`CVE-2025-${1000 + i}`, { score: 5 })));
    const moved = Array.from({ length: 4 }, (_, i) => ({ name: `cves/2025/1xxx/CVE-2025-${9000 + i}.json`, data: JSON.stringify(cveRecord("CVE-2025-0001")) }));
    release("cve_2026-12-02_1100Z", [{ name: "2026-12-02_all_CVEs_at_midnight.zip.zip", body: buildZip([{ name: "x.zip", data: buildZip([...good, ...moved]) }]) }]);
    feeds.setEnabled("cvelist", true, "user");
    const r = await feeds.update("cvelist");
    expect(r.errorCode).toBe("feed.invalid_records");
    expect(count("cvelist")).toBe(0);
  });
});
