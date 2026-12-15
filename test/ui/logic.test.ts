// Grouping of findings, self-check facts, log and notification sentences, licence families and other pure helpers,
// checked with samples shaped like the daemon's real answers (2026-12-02).

import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

const LIB = resolve(import.meta.dir, "../../src/ui/public/js/lib");
const I18N = resolve(import.meta.dir, "../../src/ui/public/i18n");
const load = (p: string): Promise<any> => import(p);

const groups = await load(resolve(LIB, "groups.js"));
const checks = await load(resolve(LIB, "checks.js"));
const logtext = await load(resolve(LIB, "logtext.js"));
const licences = await load(resolve(LIB, "licences.js"));
const data = await load(resolve(LIB, "data.js"));
const sentences = await load(resolve(LIB, "sentences.js"));
const pl = (await load(resolve(I18N, "pl.js"))).default;

/** Fake translator: key plus parameters, so tests see which sentence was chosen. */
const t = (key: string, params?: Record<string, unknown>) => (params && Object.keys(params).length ? `${key}${JSON.stringify(params)}` : key);
/** Real Polish sentences with plain {x} filling (plurals: "other"), to see what a person reads. */
const tPl = (key: string, params: Record<string, unknown> = {}) => {
  let v = pl[key];
  if (v === undefined) return key;
  if (typeof v === "object") v = v[new Intl.PluralRules("pl").select(Number(params.n ?? params.count ?? 0))] ?? v.other;
  return String(v).replace(/\{(\w+)\}/g, (m: string, k: string) => (params[k] === undefined ? m : String(params[k])));
};
const hasPl = (k: string) => k in pl;

const NOW = new Date(2026, 11, 2, 12, 0, 0).getTime();
const DAY = 86_400_000;

let nextId = 1;
function finding(o: Record<string, any>) {
  return {
    id: nextId++,
    projectId: "prj_a",
    kind: "vulnerability",
    refId: "GHSA-" + nextId,
    priority: "P3",
    severity: "medium",
    status: "open",
    kev: false,
    epss: null,
    dueAt: null,
    fixedVersion: "2.0.0",
    confidence: "confirmed",
    component: { ecosystem: "Maven", name: "org.apache.logging.log4j:log4j-core", version: "2.14.1", spec: null, sourceFile: "pom.xml", direct: true, dev: false },
    ...o,
  };
}

describe("grouping findings", () => {
  const log4j = [
    finding({ refId: "GHSA-jfh8-c2jp-5v3q", priority: "P1", kev: true, severity: "critical", dueAt: NOW + 3 * DAY, fixedVersion: "2.15.0" }),
    finding({ refId: "GHSA-7rjr-3q55-vv33", priority: "P2", severity: "critical", fixedVersion: "2.16.0", dueAt: NOW + 10 * DAY }),
    finding({ refId: "GHSA-p6xc-xr62-6r2g", priority: "P3", severity: "high", fixedVersion: "2.17.0" }),
    finding({ refId: "GHSA-8489-44mv-ggj8", priority: "P3", severity: "medium", fixedVersion: "2.17.1", status: "acknowledged" }),
  ];
  const lonely = finding({ refId: "GHSA-35jh-r3h4-6jhm", priority: "P2", component: { ecosystem: "npm", name: "lodash", version: "4.17.20", spec: null, sourceFile: "package.json", dev: false } });
  const dockerfile = [1, 2, 3].map((i) => finding({ kind: "config", refId: "docker.rule" + i, priority: "P4", component: null, fixedVersion: null, evidence: { file: "Dockerfile", line: i } }));
  const eol = [finding({ kind: "eol", refId: "eol:nodejs:16", component: null, fixedVersion: null }), finding({ kind: "eol", refId: "eol:python:3.7", component: null, fixedVersion: null })];
  const all = [...log4j, lonely, ...dockerfile, ...eol];

  test("one card per component, per configuration file, end-of-life alone", () => {
    const g = groups.groupFindings(all);
    expect(g.length).toBe(5);
    const comp = g.find((x: any) => x.type === "component");
    expect(comp).toMatchObject({ count: 4, priority: "P1", kevCount: 1, kev: true, severity: "critical", dueAt: NOW + 3 * DAY, status: "mixed", open: 3, maxFixed: "2.17.1", allFixed: true });
    expect(comp.findings[0].refId).toBe("GHSA-jfh8-c2jp-5v3q");
    expect(g[0]).toBe(comp);
    expect(g.find((x: any) => x.type === "file")).toMatchObject({ file: "Dockerfile", count: 3, priority: "P4" });
    expect(g.filter((x: any) => x.type === "single").length).toBe(3);
  });

  test("grouping can be turned off for the specialist table", () => {
    expect(groups.groupFindings(all, { byComponent: false, byFile: false }).length).toBe(all.length);
  });

  test("the same package in two projects stays two cards", () => {
    const other = log4j.map((f) => ({ ...f, id: f.id + 1000, projectId: "prj_b" }));
    expect(groups.groupFindings([...log4j, ...other]).filter((x: any) => x.type === "component").length).toBe(2);
  });

  test("summarize counts things to do, not findings", () => {
    const g = groups.groupFindings(all);
    expect(groups.summarize(g, NOW)).toEqual({ things: 5, todo: 4, later: 1, urgent: 1, urgentDue: NOW + 3 * DAY, overdue: 0, findings: all.length });
  });

  test("checkQueries asks once per component with a version, never for malicious packages", () => {
    const mal = finding({ kind: "malicious", refId: "MAL-1", component: { ecosystem: "npm", name: "evil", version: "1.0.0" } });
    const mal2 = finding({ kind: "malicious", refId: "MAL-2", component: { ecosystem: "npm", name: "evil", version: "1.0.0" } });
    const g = groups.groupFindings([...all, mal, mal2]);
    expect(groups.checkQueries(g)).toEqual([{ ecosystem: "Maven", name: "org.apache.logging.log4j:log4j-core", version: "2.14.1" }]);
    expect(groups.checkKey("Maven", "x", "1")).toBe("maven|x|1");
  });

  test("fetchAllPages reads pages of 200 up to the ceiling", async () => {
    const total = 450;
    const asked: Array<[number, number]> = [];
    const r = await groups.fetchAllPages(async (offset: number, limit: number) => {
      asked.push([offset, limit]);
      return { items: Array.from({ length: Math.max(0, Math.min(limit, total - offset)) }, (_, i) => offset + i), total };
    });
    expect(asked).toEqual([[0, 200], [200, 200], [400, 200]]);
    expect(r).toMatchObject({ total: 450, capped: false });
    expect(r.items.length).toBe(450);
    const capped = await groups.fetchAllPages(async (offset: number, limit: number) => ({ items: Array.from({ length: limit }, (_, i) => offset + i), total: 9000 }), { max: 400 });
    expect(capped).toMatchObject({ total: 9000, capped: true });
    expect(capped.items.length).toBe(400);
  });

  test("group sentences in Polish", () => {
    const g = groups.groupFindings(all);
    const comp = g.find((x: any) => x.type === "component");
    expect(sentences.groupWhat(comp, tPl)).toBe("log4j-core 2.14.1 ma 4 znane podatności, jedna jest wykorzystywana w atakach.");
    expect(sentences.groupTodo(comp, undefined, t)).toMatchObject({ text: "grp.todo.checking", pending: true });
    expect(sentences.groupTodo(comp, "2.17.1", t).text).toContain("grp.todo.upgrade");
    expect(sentences.groupTodo(comp, "2.17.1", t).command).toContain("2.17.1");
    expect(sentences.groupTodo(comp, null, tPl).text).toBe("Nie ma wersji bez znanych podatności. Rozważ zamianę paczki.");
    expect(sentences.groupTodo(comp, "error", t).text).toContain("grp.todo.upgradeAtLeast");
    expect(sentences.groupWhat(g.find((x: any) => x.type === "file"), tPl)).toBe("Dockerfile: 3 uwagi");
  });
});

describe("self-check facts", () => {
  const deps = {
    t,
    has: (k: string) => hasPl(k),
    lang: "pl",
    fmtDate: (v: string) => "D(" + v + ")",
    fmtDateTime: (v: number) => "DT(" + v + ")",
    fmtNumber: (v: number) => "N(" + v + ")",
    fmtDuration: (v: number) => "MS(" + v + ")",
  };

  test("every self-check id of src/selfcheck has a title and a description in Polish", () => {
    const src = readFileSync(resolve(import.meta.dir, "../../src/selfcheck/checks.ts"), "utf8");
    const ids = [...new Set([...src.matchAll(/^\s+id:\s*"([a-z_.]+)"/gm)].map((m) => m[1]!))];
    expect(ids.length).toBeGreaterThan(10);
    for (const id of ids) {
      expect(hasPl("check." + id)).toBe(true);
      expect(hasPl("check." + id + ".desc")).toBe(true);
    }
    expect(pl["check.canary.event_stream.desc"]).toContain("GHSA-mh6f-8j2x-4483");
  });

  test("real data becomes labels, nested rows, dates and plain identifiers", () => {
    const guards = checks.checkFacts({ id: "http.guards", status: "pass", data: { statuses: { foreign_host: 421, no_token: 401 } } }, deps);
    expect(guards.reason).toBeNull();
    expect(guards.rows[0]).toMatchObject({ label: "check.data.statuses", nested: [{ label: "check.data.statuses.foreign_host", value: "N(421)" }, { label: "check.data.statuses.no_token", value: "N(401)" }] });
    const net = checks.checkFacts({ id: "net.loopback_only", status: "pass", data: { port: 47650, probed: 4 } }, deps);
    expect(net.rows).toEqual([{ label: "check.data.port", value: "47650", mono: false }, { label: "check.data.probed", value: "N(4)", mono: false }]);
    const clock = checks.checkFacts({ id: "clock", status: "pass", data: { newestAdvisory: 1796184007841, newestKev: "2026-11-30" } }, deps);
    expect(clock.rows.map((r: any) => r.value)).toEqual(["DT(1796184007841)", "D(2026-11-30)"]);
  });

  test("skip and failure reasons are sentences, unknown ones say the code", () => {
    expect(checks.checkFacts({ id: "binary.hash", status: "skip", data: { reason: "development" } }, deps).reason).toStartWith("check.reason.development");
    const req = checks.checkFacts({ id: "canary.requests", status: "skip", data: { reason: "feed_missing", ecosystem: "PyPI" } }, deps);
    expect(req.reason).toStartWith("check.reason.feed_missing");
    expect(req.reason).toContain('"ecosystem":"PyPI"');
    expect(req.rows.map((r: any) => r.label)).toEqual(["check.data.ecosystem"]);
    expect(checks.checkFacts({ id: "x", status: "fail", data: { reason: "brand_new" } }, deps).reason).toBe('check.reason.unknown{"code":"brand_new"}');
    expect(checks.checkFacts({ id: "x", status: "fail", data: { error: "timeout" } }, deps).reason).toStartWith("check.error.timeout");
  });
});

describe("log and notification sentences", () => {
  const c = { t: tPl, has: hasPl, lang: "pl", projectName: (id: string) => (id === "prj_a" ? "sklep-web" : null) };

  test("real events read as sentences without empty placeholders", () => {
    const samples = [
      { code: "scan.finished", data: { projectId: "prj_a", status: "ok", components: 7, newFindings: 0, fixedFindings: 1, durationMs: 812 } },
      { code: "feed.updated", data: { feedId: "osv:PyPI", records: 17204, added: 14, changed: 61, removed: 0, invalid: 0, bytes: 61204331, ms: 9120 } },
      { code: "feed.failed", data: { feedId: "osv:Go", code: "feed.http_status", detail: "503", fails: 2 } },
      { code: "feed.disabled", data: { feedId: "osv:Debian", by: "user" } },
      { code: "feeds.update_requested", data: { feedId: null, force: false } },
      { code: "selfcheck.finished", data: { status: "warn", failed: [] } },
      { code: "mcp.tool_call", data: { tool: "check_packages", ms: 4, outcome: "ok", packages: 3 } },
      { code: "security.suppressed", data: { code: "security.host_rejected", count: 41 } },
      { code: "daemon.started", data: { version: "0.0.1a", port: 47650, pid: 11204 } },
      { code: "finding.status_changed", data: { findingId: 12, projectId: "prj_a", from: "open", to: "acknowledged", until: null } },
      { code: "settings.changed", data: { keys: ["notify.minPriority"] } },
      { code: "rematch.finished", data: { projects: 4, newFindings: 1, fixedFindings: 0, narrowed: true } },
      { code: "auth.session_created", data: {} },
      // round 4 (2026-12-02), fields as the daemon writes them
      { code: "finding.fixed", data: { projectId: "prj_a", count: 3, reasons: { "version.changed": 2, "source.vanished": 1 }, findings: [] } },
      { code: "source.vanished", data: { projectId: "prj_a", files: [{ file: "api/requirements.txt", findings: 4 }] } },
      { code: "source.vanished_confirmed", data: { projectId: "prj_a", files: [{ file: "a/package.json", findings: 1 }, { file: "b/package.json", findings: 2 }] } },
      { code: "project.pruned", data: { projectId: "prj_gone", reason: "folder_gone" } },
      { code: "mcp.rate_limited", data: { outcome: "rate_limited", minute: "2026-12-02T11:05:00.000Z", count: 14, tools: { check_packages: 12, scan_project: 2 }, clients: ["claude-code"] } },
      { code: "feed.shrink_accepted", data: { feedId: "osv:npm", code: "feed.mass_drop", previous: 210000, next: 120000, lost: 90000 } },
      { code: "feed.shrink_accepted", data: { feedId: "osv:npm", code: "feed.mass_drop_30d", peak: 210000, next: 140000, lost30: 70000, days: 30 } },
      { code: "feed.shrink_accepted", data: { feedId: "osv:npm", code: "feed.mass_withdrawn", withdrawn: 12000, before: 210000, limit: 10500 } },
      { code: "feed.records_gone", data: { feedId: "osv:PyPI", lost: 12, withdrawn: 3, ids: ["GHSA-1"] } },
      { code: "feed.cache_tampered", data: { feedId: "osv:npm", file: "npm-all.zip", expected: "ab", actual: "cd" } },
      { code: "feed.updated", data: { feedId: "osv:npm", records: 1, added: 1, changed: 0, removed: 0, invalid: 0, bytes: 10, ms: 5, active: 100, lost: 2 } },
      { code: "feed.updated", data: { feedId: "osv:npm", records: 1, added: 1, changed: 0, removed: 0, invalid: 0, bytes: 10, ms: 5, active: 100, lost: 90000, acceptedShrink: "feed.mass_drop" } },
      { code: "feeds.update_requested", data: { feedId: "osv:npm", force: true, acceptShrink: true } },
      { code: "daemon.drive_type_unavailable", data: {} },
      { code: "daemon.port_in_use", data: { port: 47650 } },
      { code: "security.credential_expired", data: { method: "POST", path: "/mcp", area: "mcp" } },
      { code: "security.token_redacted", data: { path: "/api/v1/clients/x/connect" } },
      { code: "settings.cache_dir_refused", data: { reason: "not_empty", errors: [], paths: [] } },
    ];
    for (const e of samples) {
      const s = logtext.eventText(e, c);
      expect(s).not.toMatch(/\{\w+\}/);
      expect(s.startsWith(e.code + ":")).toBe(false);
    }
    expect(logtext.eventText(samples[0], c)).toContain("sklep-web");
    expect(logtext.eventText(samples[4], c)).toContain("wszystkie źródła");
    expect(logtext.eventText(samples[8], c)).toContain("47650");
    expect(logtext.eventText(samples[8], c)).not.toContain("47 650");
    const text = (code: string, i = 0) => logtext.eventText(samples.filter((s) => s.code === code)[i], c);
    expect(text("finding.fixed")).toContain("zmieniona wersja: 2");
    expect(text("source.vanished")).toContain("api/requirements.txt");
    expect(text("mcp.rate_limited")).toContain("check_packages (12)");
    expect(text("feed.shrink_accepted", 2)).toMatch(/10\s500/);
    expect(text("feed.updated", 1)).toContain("nieaktywne 2");
    expect(text("feed.updated", 2)).toContain("przyjęciu spadku");
    expect(text("feeds.update_requested", 1)).toContain("przyjęciem spadku");
    expect(text("settings.cache_dir_refused")).toContain("nie jest pusty");
  });

  test("an unknown code, or a sentence that would keep a hole, falls back to the code and its fields", () => {
    expect(logtext.eventText({ code: "brand.new", data: { projectId: "prj_a", count: 2 } }, c)).toBe("brand.new: projectId: prj_a, count: 2");
    expect(logtext.eventText({ code: "client.connected", data: {} }, c)).toBe("client.connected: ");
  });

  test("outbound events as method, host, path, status, size, time", () => {
    const ok = logtext.outboundParts({ code: "outbound.get", data: { host: "osv-vulnerabilities.storage.googleapis.com", path: "/npm/all.zip", status: 304, bytes: 0, ms: 140, sourceId: "osv" } }, c);
    expect(ok).toMatchObject({ method: "GET", host: "osv-vulnerabilities.storage.googleapis.com", path: "/npm/all.zip", status: "304", source: "osv" });
    const refused = logtext.outboundParts({ code: "outbound.refused", data: { reason: "outbound.redirect_refused", host: "x.example", path: "/" } }, c);
    expect(refused.status).toBe("zablokowane");
    expect(refused.error).not.toBe("");
  });

  test("notifications with the parameters Notifier.raise writes", () => {
    const one = logtext.notificationText({ code: "finding.new_p1", params: { projectName: "sklep-web", refId: "GHSA-mh6f-8j2x-4483", priority: "P1", kind: "malicious", ecosystem: "npm", package: "event-stream", version: "3.3.6" } }, c);
    expect(one).toBe("Pilne w sklep-web: event-stream 3.3.6, GHSA-mh6f-8j2x-4483.");
    const fix = logtext.notificationText({ code: "finding.overdue", params: { projectName: "sklep-web", refId: "GHSA-35jh-r3h4-6jhm", priority: "P2", kind: "vulnerability", ecosystem: "npm", package: "lodash", version: "4.17.20", fixedVersion: "4.17.21" } }, c);
    expect(fix).toContain("4.17.21");
    expect(logtext.notificationText({ code: "finding.new_p1", params: { projectName: "api", count: 3, priority: "P1", summary: "first_scan" } }, c)).toContain("3");
    expect(logtext.notificationText({ code: "scan.blocked", params: { projectName: "api", blockAt: "P1", P1: 3, P2: 1 } }, c)).toContain("Bramka zamknięta");
    expect(logtext.notificationText({ code: "feed.failed", params: { feedId: "osv:Go", errorCode: "feed.http_status" } }, c)).toContain("osv:Go");
    expect(logtext.notificationText({ code: "brand.new", params: {} }, c)).toBe(tPl("notif.unknown", { code: "brand.new" }));
    expect(logtext.notificationText({ code: "feed.mass_drop", params: { feedId: "osv:npm", errorCode: "feed.mass_drop_30d" } }, c)).toContain("osv:npm");
    expect(logtext.notificationText({ code: "feed.cache_tampered", params: { feedId: "osv:npm", errorCode: "feed.cache_insecure" } }, c)).toContain("kontroli");
  });
});

// Every code the daemon can send to the panel has a sentence in Polish (English parity is the i18n linter's job).
// The codes are read from the sources, so a new code without a sentence fails here, not in front of a person.
describe("the dictionary covers every code of the daemon", () => {
  const SRC = resolve(import.meta.dir, "../../src");
  const walkTs = (dir: string): string[] =>
    readdirSync(dir).flatMap((n) => {
      const p = join(dir, n);
      return statSync(p).isDirectory() ? walkTs(p) : p.endsWith(".ts") ? [p] : [];
    });
  // src/cli has its own dictionary (src/cli/i18n.ts) and never talks to the panel; src/ui is the panel itself.
  const files = walkTs(SRC).filter((f) => !/[\\/]src[\\/](cli|ui)[\\/]/.test(f));
  const read = (f: string) => readFileSync(f, "utf8");
  const all = files.map((f) => ({ f, s: read(f) }));
  const collect = (re: RegExp, only?: RegExp) => {
    const out = new Set<string>();
    for (const { f, s } of all) if (!only || only.test(f.replace(/\\/g, "/"))) for (const m of s.matchAll(re)) for (const g of m.slice(1)) if (g) out.add(g);
    return out;
  };
  const missing = (prefix: string, codes: Set<string>, except: Record<string, string> = {}) => [...codes].filter((c) => !(c in except) && !hasPl(prefix + c)).sort();

  test("errors: new CzujkaError, FeedError and notFound codes have error.<code>", () => {
    const codes = collect(/new (?:CzujkaError|FeedError)\(\s*"([^"]+)"|notFound\(\s*"([^"]+)"/g);
    expect(codes.size).toBeGreaterThan(60);
    expect(missing("error.", codes)).toEqual([]);
  });

  test("audit log: every logged code has event.<code>", () => {
    const codes = collect(
      new RegExp(
        [
          /logEvent\(\s*[\w.]+,\s*(?:"[a-z]+"|[\w.]+),\s*"([^"]+)"/.source,
          // logEvent(db, "feed", updated ? "feed.updated" : "feed.unchanged", …)
          /logEvent\(\s*[\w.]+,\s*"[a-z]+",\s*[^,{"]*\?\s*"([^"]+)"\s*:\s*"([^"]+)"/.source,
          // src/http/index.ts: security events go through securityEvent, securityLog and reject
          /(?:securityEvent|securityLog)\(\s*"([^"]+)"/.source,
          /\breject\(\s*\w+,\s*\d+,\s*"([^"]+)"/.source,
        ].join("|"),
        "g",
      ),
    );
    // codes held in constants
    for (const { s } of all) for (const m of s.matchAll(/logEvent\(\s*[\w.]+,\s*"[a-z]+",\s*([A-Z_]+),/g)) {
      const def = new RegExp(`const ${m[1]} = "([^"]+)"`);
      for (const o of all) {
        const d = def.exec(o.s);
        if (d) codes.add(d[1]!);
      }
    }
    expect(codes.size).toBeGreaterThan(60);
    // Codes that knowingly never reach the panel as a sentence, each with the reason. Empty on 2026-12-02.
    const except: Record<string, string> = {};
    expect(missing("event.", codes, except)).toEqual([]);
    for (const c of ["security.credential_expired", "security.token_redacted", "feed.shrink_accepted", "source.vanished_confirmed", "mcp.rate_limited", "project.pruned"]) expect(codes.has(c)).toBe(true);
  });

  test("scan warnings: every warning code of src/scan and the engine has scanWarn.<code>", () => {
    const codes = collect(/code: "([a-z_]+(?:\.[a-z_]+)*)"/g, /\/src\/(scan|engine)\//);
    // codes held in constants: { code: SOURCE_VANISHED }, { code: GATE_EXEMPT }
    for (const { f, s } of all) if (/[\\/](scan|engine)[\\/]/.test(f)) for (const m of s.matchAll(/code: ([A-Z_]+)[,} ]/g)) {
      for (const o of all) {
        const d = new RegExp(`const ${m[1]} = "([^"]+)"`).exec(o.s);
        if (d) codes.add(d[1]!);
      }
    }
    for (const c of read(join(SRC, "scan/incomplete.ts")).matchAll(/^\s+"([a-z_.]+)",/gm)) codes.add(c[1]!);
    expect(codes.size).toBeGreaterThan(30);
    // Codes that knowingly never reach the panel as a sentence, each with the reason. Empty on 2026-12-02.
    const except: Record<string, string> = {};
    expect(missing("scanWarn.", codes, except)).toEqual([]);
    for (const c of ["rule.crashed", "source.vanished", "scan.nested_repo", "manifest.custom_registry"]) expect(codes.has(c)).toBe(true);
  });

  test("notifications: every code Notifier.raise writes has notif.<code>", () => {
    const codes = new Set<string>();
    for (const { s } of all) {
      for (const m of s.matchAll(/\.raise\(\s*([^,]+),/g)) {
        const arg = m[1]!.trim();
        if (/^"[^"]+"$/.test(arg)) codes.add(arg.slice(1, -1));
        for (const x of arg.matchAll(/[?:]\s*"([^"]+)"/g)) codes.add(x[1]!);
        if (/^[A-Z_]+$/.test(arg)) for (const o of all) {
          const d = new RegExp(`const ${arg} = "([^"]+)"`).exec(o.s);
          if (d) codes.add(d[1]!);
        }
        // raise(code, …) with `const code = a ? "x" : b ? "y" : "z";` a few lines above (the last one before the call)
        if (arg === "code") {
          const decl = [...s.slice(0, m.index).matchAll(/const code = ([^;]+);/g)].pop();
          for (const x of decl?.[1]!.matchAll(/[?:]\s*"([^"]+)"/g) ?? []) codes.add(x[1]!);
        }
      }
    }
    for (const c of ["feed.mass_drop", "feed.cache_tampered", "feed.failed", "risk.accepted_by_agent"]) expect(codes.has(c)).toBe(true);
    expect(missing("notif.", codes)).toEqual([]);
  });

  test("self-check reasons have check.reason.<reason>", () => {
    const src = read(join(SRC, "selfcheck/checks.ts"));
    const reasons = new Set([...src.matchAll(/reason: "([a-z_]+)"/g)].map((m) => m[1]!));
    expect(reasons.size).toBeGreaterThan(10);
    expect(missing("check.reason.", reasons)).toEqual([]);
  });

  test("refusal reasons of paths and of the cache folder have a precise sentence", () => {
    const local = read(join(SRC, "core/localpath.ts"));
    for (const m of local.matchAll(/new CzujkaError\("(path\.[a-z_]+)", \d+, \{ reason: "([a-z_]+)" \}\)/g)) expect(hasPl(`error.${m[1]}.${m[2]}`)).toBe(true);
    const harden = read(join(SRC, "platform/harden.ts"));
    const union = /reason: ((?:"[a-z_]+"\s*\|?\s*)+);/.exec(harden)?.[1] ?? "";
    const reasons = [...union.matchAll(/"([a-z_]+)"/g)].map((m) => m[1]!);
    expect(reasons).toContain("not_empty");
    for (const r of reasons) {
      expect(hasPl("error.settings.cache_dir_refused." + r)).toBe(true);
      expect(hasPl("cacheDir.reason." + r)).toBe(true);
    }
  });
});

describe("licence families and other helpers", () => {
  test("the panel's prefix table mirrors PREFIX_FAMILY of src/feeds/sources.ts", () => {
    const src = readFileSync(resolve(import.meta.dir, "../../src/feeds/sources.ts"), "utf8");
    const block = src.slice(src.indexOf("const PREFIX_FAMILY"), src.indexOf("};", src.indexOf("const PREFIX_FAMILY")));
    const server: Record<string, string[]> = {};
    for (const m of block.matchAll(/^\s*"?([A-Z]+)"?:\s*"(osv-[a-z]+)"/gm)) (server[m[2]!] ??= []).push(m[1]!);
    expect(Object.keys(server).length).toBeGreaterThan(10);
    for (const [fam, prefixes] of Object.entries(server)) expect([...(licences.FAMILY_PREFIXES[fam] ?? [])].sort()).toEqual([...prefixes].sort());
  });

  test("optional licences need the user's consent, prefixes from the server win", () => {
    const sources = [{ id: "osv", mode: "default" }, { id: "osv-debian", mode: "optional" }, { id: "kev", mode: "default" }];
    expect(licences.needsConsent({ id: "osv:Debian", sourceId: "osv", label: "Debian", enabled: false }, sources)).toBe(true);
    expect(licences.needsConsent({ id: "osv:Debian", sourceId: "osv", label: "Debian", enabled: true }, sources)).toBe(false);
    expect(licences.needsConsent({ id: "osv:npm", sourceId: "osv", label: "npm", enabled: false }, sources)).toBe(false);
    expect(licences.prefixesOf({ id: "osv-debian", idPrefixes: ["X"] })).toEqual(["X"]);
    expect(licences.prefixesOf({ id: "osv-debian" })).toContain("DSA");
  });

  test("a total at the ceiling of /advisories is shown as N+", () => {
    expect(data.isTotalCapped({ total: 100000 })).toBe(true);
    expect(data.isTotalCapped({ total: 12, totalCapped: true })).toBe(true);
    expect(data.isTotalCapped({ total: 99999 })).toBe(false);
  });

  test("an incomplete or failed scan keeps the gate closed", () => {
    expect(data.incompleteScan({ project: { lastScanStatus: "partial" } })).toBe("partial");
    expect(data.incompleteScan({ lastScanStatus: "error", project: {} })).toBe("error");
    expect(data.incompleteScan({ blockReasons: ["scan.failed"], project: { lastScanStatus: "ok" } })).toBe("error");
    expect(data.incompleteScan({ blockReasons: ["scan.incomplete"], project: {} })).toBe("partial");
    expect(data.incompleteScan({ project: { lastScanStatus: "ok" } })).toBe(null);
  });

  test("a vanished file closes the gate as its own state; a stale state is never green", () => {
    expect(data.incompleteScan({ blockReasons: ["findings", "source.vanished"], lastScanStatus: "ok" })).toBe("vanished");
    expect(data.incompleteScan({ blockReasons: ["source.vanished", "data.missing"], lastScanStatus: "partial" })).toBe("vanished");
    expect(data.incompleteScan({ blockReasons: ["scan.incomplete", "source.vanished"], lastScanStatus: "partial" })).toBe("partial");
    expect(data.effectiveLight({ light: "ok", blockReasons: ["source.vanished"] })).toBe("warn");
    expect(data.isStale({ stale: true })).toBe(true);
    expect(data.isStale({})).toBe(false);
    expect(data.effectiveLight({ light: "ok", blockReasons: [], stale: true })).toBe("unknown");
    expect(data.effectiveLight({ light: "alert", blockReasons: ["findings"], stale: true })).toBe("alert");
  });

  test("scan warnings pick the precise sentence from their detail", () => {
    const k = (w: any) => data.scanWarnKey(w, hasPl);
    expect(k({ code: "manifest.include_missing", file: "requirements.txt", detail: "url" }).key).toBe("scanWarn.manifest.include_missing.url");
    expect(k({ code: "manifest.include_missing", file: "requirements.txt", detail: "base.txt" })).toMatchObject({ key: "scanWarn.manifest.include_missing", params: { detail: "base.txt" } });
    expect(k({ code: "manifest.partial", file: "package.json", detail: "outside:2" })).toMatchObject({ key: "scanWarn.manifest.partial.outside", params: { n: 2 } });
    expect(k({ code: "manifest.partial", file: "pom.xml", detail: "unnamed:1" }).key).toBe("scanWarn.manifest.partial.unnamed");
    expect(k({ code: "manifest.partial", file: "x.json", detail: "3" })).toMatchObject({ key: "scanWarn.manifest.partial", params: { n: 3 } });
    expect(k({ code: "manifest.parse_failed", file: "pnpm-lock.yaml", detail: "yaml:too_many_nodes" }).key).toBe("scanWarn.manifest.parse_failed.too_many_nodes");
    expect(k({ code: "manifest.parse_failed", file: "a.json", detail: "json:bad_token@3" }).key).toBe("scanWarn.manifest.parse_failed");
    expect(k({ code: "manifest.unsupported", file: "setup.py", detail: "setup.py" }).key).toBe("scanWarn.manifest.unsupported.setup");
    // S-13: a folder that vanished or was swapped during the scan has its own sentence
    expect(k({ code: "scan.failed", detail: "scan.path_refused" }).key).toBe("scanWarn.scan.failed.scan.path_refused");
    expect(k({ code: "scan.failed", detail: "project.path_not_found" }).key).toBe("scanWarn.scan.failed.project.path_not_found");
    expect(k({ code: "scan.failed", detail: "scan.error" }).key).toBe("scanWarn.scan.failed");
    expect(k({ code: "manifest.unsupported", file: "pyproject.toml", detail: "pyproject.toml:dynamic" }).key).toBe("scanWarn.manifest.unsupported.dynamic");
    expect(k({ code: "scan.skipped_dir_not_probed", file: "packages", detail: "ref:package.json" })).toMatchObject({ key: "scanWarn.scan.skipped_dir_not_probed.ref", params: { manifest: "package.json" } });
    expect(k({ code: "scan.skipped_dir_not_probed", file: "vendor", detail: "entries:5000" }).key).toBe("scanWarn.scan.skipped_dir_not_probed.entries");
    expect(k({ code: "scan.skipped_dir_not_probed", file: "vendor/r32", detail: "repos:32" })).toMatchObject({ key: "scanWarn.scan.skipped_dir_not_probed.repos", params: { n: 32 } });
    for (const kind of ["worktree", "submodule", "vendored"]) expect(k({ code: "scan.nested_repo", file: "vendor/lib", detail: kind }).key).toBe(`scanWarn.scan.nested_repo.${kind}`);
    expect(k({ code: "scan.nested_repo", file: "vendor/lib", detail: "other" }).key).toBe("scanWarn.scan.nested_repo");
    expect(k({ code: "manifest.custom_registry", file: "requirements.txt", detail: "index-url:pypi.example.com" }).params.host).toBe("pypi.example.com");
    expect(k({ code: "brand.new", file: "x" })).toMatchObject({ key: "scanWarn.unknown", params: { code: "brand.new" } });
    for (const w of [
      { code: "rule.crashed", file: "Dockerfile", detail: "docker.root_user" },
      { code: "source.vanished", file: "api/requirements.txt", detail: "4" },
      { code: "scan.nested_repo", file: "vendor/lib" },
      { code: "scan.nested_repo", file: "vendor/lib", detail: "vendored" },
      { code: "scan.skipped_dir_not_probed", file: "vendor/r32", detail: "repos:32" },
      { code: "scan.timeout", file: "a/package-lock.json", detail: "unread:7" },
      { code: "manifest.include_missing", file: "requirements.txt", detail: "unresolved" },
    ]) expect(data.scanWarnText(w, tPl, hasPl)).not.toMatch(/\{\w+\}/);
  });

  test("feed error details become parameters; a needs_review answer is not 'no safe version'", () => {
    expect(data.feedErrorParams('{"previous":1000,"next":400,"lost":600}')).toMatchObject({ previous: 1000, next: 400, lost: 600 });
    expect(data.feedErrorParams('{"paths":["C:\\\\x","C:\\\\y"]}').paths).toBe("C:\\x, C:\\y");
    expect(data.feedErrorParams('{"previous":10')).toEqual({ detail: '{"previous":10' });
    expect(data.feedErrorParams(null)).toEqual({ detail: "" });
    expect(data.safeFromCheck({ safeVersion: "2.0.0", notes: [] })).toBe("2.0.0");
    expect(data.safeFromCheck({ safeVersion: null, notes: ["needs_review"] })).toBe("review");
    expect(data.safeFromCheck({ safeVersion: null, notes: ["no_clean_version"] })).toBe(null);
    const g = { component: { ecosystem: "npm", name: "x", version: "1.0.0", sourceFile: "package.json" }, malicious: false, maxFixed: null, allFixed: false, dev: false };
    expect(sentences.groupTodo(g, "review", t)).toMatchObject({ text: 'grp.todo.needsReview{"name":"x"}', command: null });
  });

  test("missing data closes the gate as its own state; the server's reasons decide when it sends them", () => {
    expect(data.incompleteScan({ blockReasons: ["data.missing"], lastScanStatus: "partial" })).toBe("data");
    expect(data.incompleteScan({ blockReasons: ["scan.incomplete", "data.missing"], lastScanStatus: "partial" })).toBe("partial");
    // data arrived (or a person exempted the ecosystem) after a partial scan: the gate is open
    expect(data.incompleteScan({ blockReasons: [], lastScanStatus: "partial" })).toBe(null);
    expect(data.incompleteScan({ blockReasons: ["findings"], lastScanStatus: "partial" })).toBe(null);
    expect(data.incompleteScan({ blockReasons: [], lastScanStatus: "error" })).toBe("error");
    expect(data.effectiveLight({ light: "ok", blockReasons: ["data.missing"] })).toBe("warn");
    expect(data.validateGuidelines({ gateExemptEcosystems: ["Conan"] }, Date.now())).toEqual([]);
    expect(data.validateGuidelines({ gateExemptEcosystems: "Conan" }, Date.now()).length).toBe(1);
  });
});

describe("live events", () => {
  test("the panel subscribes to every bus event (scan.progress included)", async () => {
    const sse = await load(join(LIB, "sse.js"));
    const bus = readFileSync(resolve(import.meta.dir, "../../src/core/bus.ts"), "utf8");
    const body = bus.slice(bus.indexOf("export interface BusEvents"), bus.indexOf("type Handler"));
    const names = [...body.matchAll(/^\s+"([a-z.]+)":/gm)].map((m) => m[1]);
    expect(names).toContain("scan.progress");
    expect([...sse.BUS_EVENTS].sort()).toEqual(names.sort());
  });
});

describe("composite gate, list freshness and review dates in the panel", () => {
  test("a list row not checked for freshness (stale: null) is never green; an old answer without the field stays as it was", () => {
    expect(data.freshnessUnknown({ stale: null })).toBe(true);
    expect(data.freshnessUnknown({})).toBe(false);
    expect(data.effectiveLight({ light: "ok", blockReasons: [], stale: null })).toBe("unknown");
    expect(data.effectiveLight({ light: "ok", blockReasons: [], stale: false })).toBe("ok");
    expect(data.effectiveLight({ light: "ok", blockReasons: [] })).toBe("ok");
  });

  test("start headline: nothing to do but a repository changed (or was not checked) is not 'all clear'", () => {
    const ov = (stale: boolean | null) => ({ light: "ok", projects: [{ kind: "repo", lastScanAt: 1, stale }] });
    const sum = { todo: 0, urgent: 0, urgentDue: null };
    expect(sentences.headlineGroups(ov(false), sum, 0, t, "pl")).toEqual({ title: "start.headline.ok", tone: "ok" });
    expect(sentences.headlineGroups(ov(true), sum, 0, t, "pl")).toEqual({ title: "start.headline.stale", tone: "unknown" });
    expect(sentences.headlineGroups(ov(null), sum, 0, t, "pl")).toEqual({ title: "start.headline.unchecked", tone: "unknown" });
  });

  test("reviewBy is checked in hand-written guidelines; dates are local days", () => {
    expect(data.validateGuidelines({ blockAt: "never", reviewBy: { blockAt: "2027-01-01" } }, Date.now())).toEqual([]);
    expect(data.validateGuidelines({ reviewBy: { blockAt: "soon" } }, Date.now()).map((x: any) => x.code)).toEqual(["gl.reviewDate"]);
    expect(data.validateGuidelines({ reviewBy: { note: "2027-01-01" } }, Date.now()).map((x: any) => x.code)).toEqual(["gl.unknownKey"]);
    expect(data.addDaysTo("2026-12-30", 3)).toBe("2027-01-02");
    expect(data.localDay(new Date(2026, 11, 5, 23, 30).getTime())).toBe("2026-12-05");
  });

  test("renewing and removing an exception", () => {
    const now = new Date(2026, 11, 5, 12).getTime();
    const g = { exclude: ["a"], reviewBy: { exclude: "2026-11-01" } };
    expect(data.withFreshReview(g, "exclude", now).reviewBy).toEqual({ exclude: "2027-03-05" });
    const running = { exclude: ["a"], reviewBy: { exclude: "2027-01-01" } };
    expect(data.withFreshReview(running, "exclude", now)).toBe(running);
    expect(data.withoutLoosening({ blockAt: "never", exclude: ["a"], reviewBy: { blockAt: "2027-01-01", exclude: "2027-01-01" } }, "blockAt")).toEqual({ exclude: ["a"], reviewBy: { exclude: "2027-01-01" } });
    expect(data.withoutLoosening({ blockAt: "never", reviewBy: { blockAt: "2027-01-01" } }, "blockAt")).toEqual({});
    expect(data.loosensGate({ minSeverity: "unknown" }, "minSeverity")).toBe(false);
    expect(data.loosensGate({ gateExemptEcosystems: ["Hex"] }, "gateExemptEcosystems")).toBe(true);
  });

  test("notification and event sentences name the setting whose review date passed", () => {
    const c = { t: tPl, has: hasPl, lang: "pl" };
    const n = logtext.notificationText({ code: "guidelines.review_expired", params: { projectName: "sklep", setting: "blockAt", until: "2026-12-01" } }, c);
    expect(n).toContain("sklep");
    expect(n).toContain(pl["review.key.blockAt"]);
    const e = logtext.eventText({ code: "guidelines.review_expired", data: { projectId: "prj_1", setting: "exclude", until: "2026-12-01" } }, { ...c, projectName: () => "sklep" });
    expect(e).toContain(pl["review.key.exclude"]);
  });
});
