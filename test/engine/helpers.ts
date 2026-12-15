// Test doubles for the engine: in-memory core, seeded public data, fake feeds/scanner/platform.

import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Bus } from "../../src/core/bus.ts";
import { DEFAULT_SETTINGS, type Settings } from "../../src/core/config.ts";
import type { AffectedCheck, Core, EngineModule, FeedsModule, PlatformModule, ScannerModule, VersionScheme } from "../../src/core/contracts.ts";
import { openDb, type Db } from "../../src/core/db.ts";
import { normalizeName } from "../../src/core/ecosystems.ts";
import { createLogger } from "../../src/core/log.ts";
import { resolvePaths } from "../../src/core/paths.ts";
import type { Component, ConfigHit, FeedInfo, InventoryResult, NotificationRow, OsvRange, ScanResult, Severity, SourceInfo } from "../../src/core/types.ts";
import { createEngine } from "../../src/engine/index.ts";

export const DAY = 86_400_000;
/** Fixed clock: 2026-12-02 12:00 local-ish. */
export const T0 = Date.parse("2026-12-02T12:00:00Z");

// ---------------------------------------------------------------- semver-ish scheme (test double)

const VRE = /^v?(\d+(?:\.\d+)*)(?:[-+].*)?$/;
function parts(v: string): number[] {
  const m = VRE.exec(v.trim());
  if (!m) throw new Error("bad version");
  return m[1]!.split(".").map(Number);
}
export function cmp(a: string, b: string): number {
  const x = parts(a);
  const y = parts(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}
const scheme: VersionScheme = {
  id: "semver",
  parse: (v) => (VRE.test(v) ? parts(v) : null),
  compare: cmp,
  valid: (v) => VRE.test(v.trim()),
};

export function fakeIsAffected(_eco: string, version: string | null, entry: { ranges: OsvRange[]; versions: string[] }): AffectedCheck {
  if (version === null || !scheme.valid(version)) {
    return { affected: true, confidence: "needs_review", fixedVersion: null, matchedRange: null };
  }
  if (entry.versions.includes(version)) return { affected: true, confidence: "confirmed", fixedVersion: null, matchedRange: `=${version}` };
  for (const r of entry.ranges) {
    if (r.type === "GIT") continue;
    let intro: string | null = null;
    for (const e of r.events) {
      if (e.introduced !== undefined) intro = e.introduced;
      else if ((e.fixed !== undefined || e.last_affected !== undefined) && intro !== null) {
        const lo = intro === "0" || cmp(version, intro) >= 0;
        if (e.fixed !== undefined && lo && cmp(version, e.fixed) < 0) {
          return { affected: true, confidence: "confirmed", fixedVersion: e.fixed, matchedRange: `>=${intro} <${e.fixed}` };
        }
        if (e.last_affected !== undefined && lo && cmp(version, e.last_affected) <= 0) {
          return { affected: true, confidence: "confirmed", fixedVersion: null, matchedRange: `>=${intro} <=${e.last_affected}` };
        }
        intro = null;
      }
    }
    if (intro !== null && (intro === "0" || cmp(version, intro) >= 0)) {
      return { affected: true, confidence: "confirmed", fixedVersion: null, matchedRange: `>=${intro}` };
    }
  }
  return { affected: false, confidence: "confirmed", fixedVersion: null, matchedRange: null };
}

export class FakeScanner implements ScannerModule {
  result: ScanResult = { root: "", components: [], configHits: [], warnings: [], files: [], ecosystems: [], durationMs: 1 };
  inv: InventoryResult = { platform: "linux", osName: "Debian GNU/Linux", osVersion: "12", items: [], warnings: [], durationMs: 1 };
  scans = 0;
  delayMs = 0;
  lastOpts: unknown = null;
  async scanPath(root: string, opts?: { exclude?: string[]; disabledRules?: string[] }): Promise<ScanResult> {
    this.scans++;
    this.lastOpts = opts ?? null;
    if (this.delayMs) await new Promise((r) => setTimeout(r, this.delayMs));
    return { ...this.result, root, components: this.result.components.map((c) => ({ ...c })) };
  }
  async checkConfig(): Promise<ConfigHit[]> {
    return [];
  }
  rules() {
    return [{ id: "docker.user_root", severity: "high" as Severity, area: "docker", references: ["https://docs.docker.com/"] }];
  }
  async inventory(): Promise<InventoryResult> {
    return this.inv;
  }
  scheme(): VersionScheme {
    return scheme;
  }
  isAffected = fakeIsAffected;
  supported() {
    return [];
  }
}

export class FakeFeeds implements FeedsModule {
  feeds: FeedInfo[] = [];
  ensured: string[][] = [];
  sources(): SourceInfo[] {
    return [
      {
        id: "osv",
        title: "OSV",
        publisher: "Google",
        homepage: "https://osv.dev",
        licenceName: "CC-BY-4.0",
        licenceUrl: "https://creativecommons.org/licenses/by/4.0/",
        requiredNotice: null,
        attribution: "OSV",
        mode: "default",
        hosts: ["osv-vulnerabilities.storage.googleapis.com"],
      },
    ];
  }
  list() {
    return this.feeds;
  }
  async update(): Promise<never> {
    throw new Error("not in tests");
  }
  async updateAll(): Promise<never> {
    throw new Error("not in tests");
  }
  setEnabled(): FeedInfo {
    throw new Error("not in tests");
  }
  ensureEcosystems(e: string[]) {
    this.ensured.push(e);
    return [];
  }
  startScheduler() {}
  stopScheduler() {}
  isBusy() {
    return false;
  }
  cacheInfo() {
    return { dir: "", bytes: 0, files: 0, maxBytes: 0 };
  }
  cleanCache() {
    return { removedFiles: 0, freedBytes: 0 };
  }
  snapshots() {
    return { dir: "", bytes: 0, keep: 2, maxBytes: 0, maxAgeDays: 30, items: [] };
  }
  async rollback(): Promise<never> {
    throw new Error("no snapshots in engine tests");
  }
  outbound = {
    fetch: async (): Promise<Response> => {
      throw new Error("no network in tests");
    },
    download: async (): Promise<never> => {
      throw new Error("no network in tests");
    },
    allowedHosts: () => [],
  };

  /** Marks an OSV ecosystem feed as downloaded at `at` (replaces an earlier entry of the same feed, moves it last). */
  okFeed(ecosystem: string, at: number, intervalMinutes = 360) {
    this.feeds = this.feeds.filter((f) => f.id !== `osv:${ecosystem}`);
    this.feeds.push({
      id: `osv:${ecosystem}`,
      sourceId: "osv",
      label: ecosystem,
      enabled: true,
      enabledBy: "default",
      url: "https://example.invalid",
      status: "ok",
      records: 1,
      bytes: 1,
      sha256: null,
      lastAttemptAt: at,
      lastSuccessAt: at,
      lastChangedAt: at,
      nextDueAt: null,
      errorCode: null,
      errorDetail: null,
      intervalMinutes,
      touchedTruncated: false,
    });
  }
}

export class FakePlatform implements PlatformModule {
  sent: NotificationRow[] = [];
  async notify(n: NotificationRow) {
    this.sent.push(n);
  }
  async openPanel() {}
  autostart = { status: async () => ({ installed: false, running: false, method: "none" }), install: async () => {}, uninstall: async () => {} };
  clients = { list: async () => [], connect: async () => ({ files: [], backups: [] }), disconnect: async () => ({ files: [] }) };
}

// ---------------------------------------------------------------- harness

export interface Harness {
  db: Db;
  core: Core;
  bus: Bus;
  clock: { now: number };
  settings: Partial<Settings>;
  feeds: FakeFeeds;
  scanner: FakeScanner;
  platform: FakePlatform;
  engine: EngineModule;
  dirs: string[];
  mkProjectDir(name?: string): string;
  cleanup(): void;
  internal(): { hourly(): void; watchTick(): void; expireStatuses(): number; flushRematch(): void };
}

export function harness(settings: Partial<Settings> = {}): Harness {
  const db = openDb({ file: ":memory:" });
  const bus = new Bus();
  const clock = { now: T0 };
  const s: Partial<Settings> = { ...settings };
  const core: Core = {
    db,
    bus,
    log: createLogger({ stderr: false, level: "error" }),
    paths: resolvePaths(join(tmpdir(), "czujka-engine-test")),
    setting: (k) => (k in s ? s[k] : DEFAULT_SETTINGS[k]) as never,
    now: () => clock.now,
  };
  const feeds = new FakeFeeds();
  // N-10: a project with npm components and no npm data is blocked ("data.missing"); most tests are about npm
  // packages with data, so the npm feed is there unless a test removes it (h.feeds.feeds = []).
  feeds.okFeed("npm", T0);
  const scanner = new FakeScanner();
  const platform = new FakePlatform();
  const engine = createEngine(core, { feeds, scanner, platform });
  const dirs: string[] = [];
  const root = mkdtempSync(join(tmpdir(), "czujka-eng-"));
  dirs.push(root);
  return {
    db,
    core,
    bus,
    clock,
    settings: s,
    feeds,
    scanner,
    platform,
    engine,
    dirs,
    mkProjectDir(name = "app") {
      const d = join(root, name);
      mkdirSync(d, { recursive: true });
      writeFileSync(join(d, "package-lock.json"), "{}");
      return d;
    },
    cleanup() {
      engine.stop();
      for (const d of dirs) rmSync(d, { recursive: true, force: true });
      db.close();
    },
    internal() {
      return (engine as unknown as { _internal: ReturnType<Harness["internal"]> })._internal;
    },
  };
}

// ---------------------------------------------------------------- seeding

export interface AdvSeed {
  id: string;
  ecosystem?: string;
  name?: string;
  ranges?: OsvRange[];
  versions?: string[];
  fixed?: string[];
  severity?: Severity;
  cvss?: number | null;
  aliases?: string[];
  related?: string[];
  malicious?: boolean;
  withdrawn?: number | null;
  summary?: string;
  details?: string;
  published?: number;
  modified?: number;
  cwe?: string[];
  refs?: Array<{ type: string; url: string }>;
  feedId?: string;
  extraAffected?: Array<{ ecosystem: string; name: string; ranges: OsvRange[] }>;
}

export const range = (introduced: string, fixed?: string): OsvRange[] => [
  { type: "SEMVER", events: fixed ? [{ introduced }, { fixed }] : [{ introduced }] },
];

export function addAdvisory(db: Db, a: AdvSeed): void {
  const eco = a.ecosystem ?? "npm";
  const source = a.id.split("-")[0]!.toUpperCase();
  db.run(
    "INSERT INTO advisory (id, feed_id, source, summary, details, published, modified, withdrawn, severity, cvss_score, cvss_vector, cwe, malicious) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
    [
      a.id,
      a.feedId ?? `osv:${eco}`,
      source,
      a.summary ?? null,
      a.details ?? null,
      a.published ?? T0 - 30 * DAY,
      a.modified ?? T0 - 10 * DAY,
      a.withdrawn ?? null,
      a.severity ?? "unknown",
      a.cvss ?? null,
      null,
      JSON.stringify(a.cwe ?? []),
      a.malicious ? 1 : 0,
    ],
  );
  const affected = a.name ? [{ ecosystem: eco, name: a.name, ranges: a.ranges ?? [], versions: a.versions ?? [], fixed: a.fixed }] : [];
  for (const x of a.extraAffected ?? []) affected.push({ ...x, versions: [], fixed: undefined });
  for (const x of affected) {
    const fixed = x.fixed ?? x.ranges.flatMap((r) => r.events.map((e) => e.fixed).filter((f): f is string => !!f));
    db.run("INSERT INTO affected (advisory_id, ecosystem, ecosystem_full, name, purl, ranges, versions, fixed) VALUES (?,?,?,?,?,?,?,?)", [
      a.id,
      x.ecosystem.split(":")[0]!,
      x.ecosystem,
      normalizeName(x.ecosystem, x.name),
      null,
      JSON.stringify(x.ranges),
      JSON.stringify(x.versions),
      JSON.stringify(fixed),
    ]);
  }
  for (const al of a.aliases ?? []) db.run("INSERT INTO alias (advisory_id, alias, kind) VALUES (?,?, 'alias')", [a.id, al]);
  for (const al of a.related ?? []) db.run("INSERT INTO alias (advisory_id, alias, kind) VALUES (?,?, 'related')", [a.id, al]);
  for (const r of a.refs ?? []) db.run("INSERT INTO reference (advisory_id, type, url) VALUES (?,?,?)", [a.id, r.type, r.url]);
  db.run("INSERT INTO advisory_fts (id, summary, details, packages, aliases) VALUES (?,?,?,?,?)", [
    a.id,
    a.summary ?? "",
    a.details ?? "",
    affected.map((x) => `${x.ecosystem} ${x.name}`).join(" "),
    (a.aliases ?? []).join(" "),
  ]);
}

export function addKev(db: Db, cve: string, o: { vendor?: string; product?: string; dateAdded?: string; ransomware?: boolean } = {}): void {
  db.run("INSERT INTO kev (cve_id, vendor, product, name, date_added, due_date, ransomware, required_action, notes) VALUES (?,?,?,?,?,?,?,?,?)", [
    cve,
    o.vendor ?? "Vendor",
    o.product ?? "Product",
    `${o.vendor ?? "Vendor"} ${o.product ?? "Product"} Vulnerability`,
    o.dateAdded ?? "2026-11-01",
    null,
    o.ransomware ? 1 : 0,
    null,
    null,
  ]);
}

export function addEpss(db: Db, cve: string, score: number, opts: { refresh?: boolean } = {}): void {
  db.run("INSERT INTO epss (cve_id, score, percentile, date) VALUES (?,?,?,?)", [cve, score, 0.9, "2026-12-01"]);
  // epss has no triggers (bulk replace): the engine refreshes adv_search.epss after an EPSS feed update
  // (feed.finished, tested in public.test.ts). Seeding does the same for the advisories that name this CVE.
  if (opts.refresh !== false) {
    db.run(
      "UPDATE adv_search SET epss = (SELECT max(e.score) FROM adv_cve c JOIN epss e ON e.cve_id = c.cve WHERE c.rid = adv_search.rowid) WHERE rowid IN (SELECT rid FROM adv_cve WHERE cve = ?)",
      [cve],
    );
  }
}

export function addEol(
  db: Db,
  product: string,
  label: string,
  aliases: string[],
  cycles: Array<{ cycle: string; eolFrom: string | null; releaseDate?: string; latest?: string; isEol?: boolean }>,
): void {
  db.run("INSERT INTO eol_product (product, label, category, aliases, link) VALUES (?,?,?,?,?)", [product, label, "lang", JSON.stringify(aliases), `https://endoflife.date/${product}`]);
  for (const c of cycles) {
    db.run(
      "INSERT INTO eol (product, cycle, label, release_date, eol_from, is_eol, is_maintained, lts, latest, latest_date, link) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
      [product, c.cycle, c.cycle, c.releaseDate ?? null, c.eolFrom, c.isEol ? 1 : 0, c.isEol ? 0 : 1, 0, c.latest ?? null, null, null],
    );
  }
}

export function comp(name: string, version: string | null, o: Partial<Component> = {}): Component {
  return { ecosystem: "npm", name, version, kind: "package", sourceFile: "package-lock.json", direct: true, dev: false, ...o };
}

/** The canonical lodash pair used by the canaries. */
export function seedLodash(db: Db): void {
  addAdvisory(db, {
    id: "GHSA-35jh-r3h4-6jhm",
    name: "lodash",
    ranges: range("0", "4.17.21"),
    severity: "high",
    cvss: 7.2,
    aliases: ["CVE-2021-23337"],
    summary: "Command Injection in lodash",
    details: "lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function.",
    cwe: ["CWE-77"],
    refs: [
      { type: "WEB", url: "https://example.com/blog" },
      { type: "FIX", url: "https://github.com/lodash/lodash/commit/3469357" },
      { type: "ADVISORY", url: "https://nvd.nist.gov/vuln/detail/CVE-2021-23337" },
      { type: "WEB", url: "javascript:alert(1)" },
      { type: "WEB", url: "http://insecure.example.com/" },
    ],
  });
}
