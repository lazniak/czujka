// Pure panel functions, loaded straight from the browser modules (plain ES modules, no build step).

import { describe, expect, test } from "bun:test";
import { resolve } from "node:path";

const LIB = resolve(import.meta.dir, "../../src/ui/public/js/lib");
const VIEWS = resolve(import.meta.dir, "../../src/ui/public/js/views");
const load = (p: string): Promise<any> => import(p);

const format = await load(resolve(LIB, "format.js"));
const sentences = await load(resolve(LIB, "sentences.js"));
const fix = await load(resolve(LIB, "fix.js"));
const filters = await load(resolve(LIB, "filters.js"));
const links = await load(resolve(LIB, "links.js"));
const data = await load(resolve(LIB, "data.js"));

/** Fake translator: shows the key and the parameters, so tests see which sentence was chosen. */
const t = (key: string, params?: Record<string, unknown>) => (params && Object.keys(params).length ? `${key}${JSON.stringify(params)}` : key);
const NOW = new Date(2026, 11, 2, 12, 0, 0).getTime(); // Wednesday noon, local time
const DAY = 86_400_000;

describe("deadlines", () => {
  test("describeDue covers every state", () => {
    expect(format.describeDue(null, NOW)).toMatchObject({ key: "due.onUpdate", state: "none" });
    expect(format.describeDue(NOW - 2 * DAY, NOW)).toMatchObject({ key: "due.overdue", params: { n: 2 }, state: "overdue" });
    expect(format.describeDue(NOW + 2 * 3_600_000, NOW)).toMatchObject({ key: "due.today", state: "today" });
    expect(format.describeDue(NOW + DAY, NOW)).toMatchObject({ key: "due.tomorrow", state: "tomorrow" });
    expect(format.describeDue(NOW + 2 * DAY, NOW)).toMatchObject({ key: "due.weekday", params: { n: 2, weekday: 5 }, state: "soon" });
    expect(format.describeDue(NOW + 10 * DAY, NOW)).toMatchObject({ key: "due.inDays", params: { n: 10 }, state: "later" });
  });
  test("dueText picks the weekday phrase", () => {
    expect(sentences.dueText(NOW + 2 * DAY, NOW, t, "pl")).toBe('due.weekday{"by":"day.by.5","n":2}');
  });
  test("data age levels", () => {
    expect(format.dataAgeLevel(null, NOW)).toBe("none");
    expect(format.dataAgeLevel(NOW - 3_600_000, NOW)).toBe("fresh");
    expect(format.dataAgeLevel(NOW - 30 * 3_600_000, NOW)).toBe("day");
    expect(format.dataAgeLevel(NOW - 5 * DAY, NOW)).toBe("old");
  });
  test("bytes use decimal units, dates are plain YYYY-MM-DD in UTC", () => {
    expect(format.fmtBytes(1_500_000, "en")).toContain("1.5");
    expect(format.fmtDate("2026-04-30", "en")).toContain("2026");
    expect(format.isoDay(NOW)).toBe("2026-12-02");
  });
});

describe("sentences from codes", () => {
  const base = { id: 1, priority: "P1", dueAt: NOW + DAY, status: "open", confidence: "confirmed", evidence: {}, reasons: [] };
  test("vulnerability with severity and Maven short name", () => {
    const f = { ...base, kind: "vulnerability", severity: "critical", refId: "GHSA-jfh8-c2jp-5v3q", component: { ecosystem: "Maven", name: "org.apache.logging.log4j:log4j-core", version: "2.14.1", sourceFile: "pom.xml" }, fixedVersion: "2.15.0" };
    expect(sentences.findingWhat(f, t, "en")).toBe('what.vulnerability{"sev":"sevAdj.critical","pkg":"log4j-core 2.14.1"}');
    const todo = sentences.findingTodo(f, t);
    expect(todo.text).toBe('todo.upgrade{"name":"log4j-core","version":"2.15.0"}');
    expect(todo.command).toBe("mvn versions:use-dep-version -Dincludes=org.apache.logging.log4j:log4j-core -DdepVersion=2.15.0 -DforceVersion=true");
  });
  test("malicious package gives a remove command", () => {
    const f = { ...base, kind: "malicious", severity: "critical", refId: "GHSA-mh6f-8j2x-4483", component: { ecosystem: "npm", name: "event-stream", version: "3.3.6", sourceFile: "package-lock.json" }, fixedVersion: null };
    expect(sentences.findingWhat(f, t, "en")).toBe('what.malicious{"pkg":"event-stream 3.3.6"}');
    expect(sentences.findingTodo(f, t).command).toBe("npm uninstall event-stream");
  });
  test("end of life uses the product label and the date", () => {
    const f = { ...base, kind: "eol", severity: "high", refId: "eol:nodejs:16", component: { ecosystem: "runtime", name: "node", version: "16.20.2" }, evidence: { eolFrom: "2023-09-11" }, fixedVersion: "24.11.1" };
    expect(sentences.findingWhat(f, t, "en")).toMatch(/^what\.eol\{"product":"Node\.js","cycle":"16","date":".+2023.*"\}$/);
    expect(sentences.findingTodo(f, t).text).toBe('todo.eol{"product":"Node.js","latest":"24.11.1"}');
  });
  test("config rule without a translation falls back to the code", () => {
    const f = { ...base, kind: "config", severity: "high", refId: "docker.user_root", component: null, evidence: { file: "Dockerfile", line: 4 }, fixedVersion: null };
    expect(sentences.findingWhat(f, t, "en")).toBe('what.config{"rule":"docker.user_root","file":"Dockerfile"}');
    expect(sentences.findingTodo(f, t).text).toBe('todo.configWhere{"file":"Dockerfile","line":4}');
  });
  test("unknown version asks for a review", () => {
    const f = { ...base, kind: "vulnerability", severity: "high", refId: "X", component: { ecosystem: "npm", name: "lodash", version: null, spec: "^4.17.0" }, fixedVersion: "4.17.21" };
    expect(sentences.findingTodo(f, t)).toEqual({ text: 'todo.review{"name":"lodash","spec":"^4.17.0"}', command: null });
  });
  test("headline", () => {
    const ov = { light: "alert", open: { P1: 2, P2: 1, P3: 0, P4: 4 }, projects: [{}] };
    expect(sentences.headline(ov, NOW + DAY, NOW, t, "en")).toEqual({ title: 'start.headline.urgent{"todo":"start.todo{\\"n\\":3}","urgent":"start.urgent{\\"n\\":2,\\"by\\":\\"by.tomorrow\\"}"}', tone: "alert" });
    expect(sentences.headline({ light: "ok", open: { P1: 0, P2: 0, P3: 0, P4: 1 }, projects: [{}] }, null, NOW, t, "en")).toEqual({ title: "start.headline.ok", tone: "ok" });
    expect(sentences.headline({ light: "unknown", open: {}, projects: [] }, null, NOW, t, "en").title).toBe("start.headline.noProjects");
  });
  test("priority reasons map to keys", () => {
    const tt = (k: string) => (k === "reason.epss_0_5" ? "EPSS ≥ 50%" : k);
    expect(sentences.reasonText("epss>=0.5", tt)).toBe("EPSS ≥ 50%");
    expect(sentences.reasonText("weird:code", tt)).toBe("weird:code");
  });
});

describe("fix commands per ecosystem", () => {
  test.each([
    ["npm", "lodash", "4.17.21", {}, "npm install lodash@4.17.21"],
    ["npm", "lodash", "4.17.21", { sourceFile: "pnpm-lock.yaml", dev: true }, "pnpm add -D lodash@4.17.21"],
    ["npm", "@scope/pkg", "1.0.0", { sourceFile: "web/yarn.lock" }, "yarn add @scope/pkg@1.0.0"],
    ["npm", "lodash", "4.17.21", { sourceFile: "bun.lock" }, "bun add lodash@4.17.21"],
    ["PyPI", "requests", "2.32.0", {}, 'pip install -U "requests>=2.32.0"'],
    ["PyPI", "requests", "2.32.0", { sourceFile: "poetry.lock" }, 'poetry add "requests>=2.32.0"'],
    ["PyPI", "requests", "2.32.0", { sourceFile: "uv.lock" }, 'uv add "requests>=2.32.0"'],
    ["crates.io", "hyper", "0.14.26", {}, "cargo update -p hyper --precise 0.14.26"],
    ["Go", "golang.org/x/net", "0.23.0", {}, "go get golang.org/x/net@v0.23.0"],
    ["NuGet", "Newtonsoft.Json", "13.0.1", {}, "dotnet add package Newtonsoft.Json --version 13.0.1"],
    ["Packagist", "guzzlehttp/guzzle", "7.4.5", {}, 'composer require "guzzlehttp/guzzle:^7.4.5"'],
    ["RubyGems", "rails", "7.0.8", {}, "bundle update --conservative rails"],
  ])("%s %s -> %s", (eco, name, version, opts, expected) => {
    expect(fix.fixCommand(eco, name, version, opts)).toBe(expected);
  });
  test("Gradle projects and unsafe names give no command", () => {
    expect(fix.fixCommand("Maven", "a:b", "1.0", { sourceFile: "build.gradle.kts" })).toBeNull();
    expect(fix.fixCommand("npm", "lodash; rm -rf /", "1.0.0")).toBeNull();
    expect(fix.fixCommand("npm", "lodash", "1.0.0 && curl x")).toBeNull();
    expect(fix.fixCommand("npm", "$(whoami)", "1.0.0")).toBeNull();
    expect(fix.fixCommand("npm", "lodash", "")).toBeNull();
    expect(fix.fixCommand("Unknown", "x", "1")).toBeNull();
  });
  test("remove commands", () => {
    expect(fix.removeCommand("PyPI", "reqeusts", {})).toBe("pip uninstall -y reqeusts");
    expect(fix.removeCommand("npm", "x`y`", {})).toBeNull();
  });
  test("MCP snippet is valid JSON for both transports", () => {
    expect(JSON.parse(fix.mcpSnippet("stdio", "http://127.0.0.1:47650")).mcpServers.czujka.command).toBe("czujka");
    expect(JSON.parse(fix.mcpSnippet("http", "http://127.0.0.1:47650")).mcpServers.czujka.url).toBe("http://127.0.0.1:47650/mcp");
  });
});

describe("filters from the address", () => {
  test("parseHash and buildHash round trip", () => {
    const { path, params } = filters.parseHash("#/explore/?q=log4j&sev=critical");
    expect(path).toBe("/explore");
    expect(params.get("q")).toBe("log4j");
    expect(filters.buildHash("/kev", { q: "x y", ransomware: true, page: null })).toBe("#/kev?q=x+y&ransomware=1");
  });
  test("explorer state validates and clamps", () => {
    const s = filters.explorerFromParams(new URLSearchParams("q=rce&sev=critical,bogus,high,critical&kev=1&epss=7&cwe=79&src=ghsa&from=2026-01-01&to=bad&sort=nope&order=asc&page=-3&size=33"));
    expect(s).toMatchObject({ q: "rce", sev: ["critical", "high"], kev: true, epss: 1, cwe: "CWE-79", src: "GHSA", from: "2026-01-01", to: "", sort: "relevance", order: "asc", page: 1, size: 50 });
  });
  test("defaults stay out of the address, API names map", () => {
    const s = filters.explorerFromParams(new URLSearchParams("q=x&mal=1&me=1&sort=epss&page=2&size=100"));
    expect(filters.explorerToParams(s)).toBe("q=x&mal=1&me=1&sort=epss&page=2&size=100");
    expect(filters.explorerToApi(s)).toEqual({ limit: "100", offset: "100", q: "x", malicious: "true", affectsMe: "true", sort: "epss", order: "desc" });
    expect(filters.explorerToParams(filters.explorerFromParams(new URLSearchParams("")))).toBe("");
  });
  test("query syntax", () => {
    expect(filters.parseQuery('log4j "remote code" deseriali*')).toEqual([{ kind: "word", text: "log4j" }, { kind: "phrase", text: "remote code" }, { kind: "prefix", text: "deseriali" }]);
  });
  test("readParams", () => {
    expect(filters.readParams(new URLSearchParams("q=a&ransomware=true&page=x"), { q: "text", ransomware: "bool", page: "page" })).toEqual({ q: "a", ransomware: true, page: 1 });
  });
});

describe("safe links", () => {
  test.each(["javascript:alert(1)", " JavaScript:alert(1)", "data:text/html,<b>x</b>", "http://example.com", "//evil.example/x", "https://user:pw@example.com/", "https://exa mple.com", "https://example.com/\u0000", "vbscript:x", "", "ftp://x"])("refuses %p", (u) => {
    expect(links.safeExternalUrl(u)).toBeNull();
  });
  test("accepts https and keeps it", () => {
    expect(links.safeExternalUrl("https://github.com/advisories/GHSA-jfh8-c2jp-5v3q")).toBe("https://github.com/advisories/GHSA-jfh8-c2jp-5v3q");
    expect(links.urlDomain("https://www.cve.org/x")).toBe("cve.org");
  });
  test("internal hrefs pass, tricks do not", () => {
    expect(links.safeHref("#/explore")).toBe("#/explore");
    expect(links.safeHref("/img/ui.svg#i-bell")).toBe("/img/ui.svg#i-bell");
    expect(links.safeHref("//evil.example")).toBeNull();
    expect(links.safeHref("/\\evil.example")).toBeNull();
    expect(links.safeHref("javascript:alert(1)")).toBeNull();
  });
  test("identifier links", () => {
    expect(links.advisoryUrl("cve-2021-44228")).toBe("https://www.cve.org/CVERecord?id=CVE-2021-44228");
    expect(links.advisoryUrl("GHSA-jfh8-c2jp-5v3q")).toBe("https://github.com/advisories/GHSA-jfh8-c2jp-5v3q");
    expect(links.advisoryUrl("RUSTSEC-2024-0001")).toBe("https://rustsec.org/advisories/RUSTSEC-2024-0001.html");
    expect(links.advisoryUrl("MAL-2025-41392")).toBe("https://osv.dev/vulnerability/MAL-2025-41392");
    expect(links.cweUrl("CWE-79")).toBe("https://cwe.mitre.org/data/definitions/79.html");
    expect(links.cweUrl("CWE-79<script>")).toBeNull();
    expect(links.registryUrl("Maven", "org.apache:x")).toBe("https://central.sonatype.com/artifact/org.apache/x");
    expect(links.registryUrl("npm", "@scope/pkg")).toBe("https://www.npmjs.com/package/%40scope/pkg");
    expect(links.looksLikeId("GHSA-jfh8-c2jp-5v3q")).toBe(true);
    expect(links.looksLikeId("log4j")).toBe(false);
  });
});

describe("data helpers", () => {
  test("CVSS vector taken apart", () => {
    expect(data.parseCvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")).toEqual({ version: "3.1", metrics: [{ key: "AV", value: "N" }, { key: "AC", value: "L" }, { key: "PR", value: "N" }, { key: "UI", value: "N" }, { key: "S", value: "C" }, { key: "C", value: "H" }, { key: "I", value: "H" }, { key: "A", value: "H" }] });
    expect(data.parseCvss("CVSS:3.1/AV:N/<img>")).toBeNull();
    expect(data.parseCvss(null)).toBeNull();
  });
  test("OSV ranges as text", () => {
    expect(data.rangesText([{ type: "ECOSYSTEM", events: [{ introduced: "2.0.0" }, { fixed: "2.15.0" }] }])).toEqual(["≥ 2.0.0, < 2.15.0"]);
    expect(data.rangesText([{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }])).toEqual(["< 4.17.21"]);
    expect(data.rangesText([{ type: "SEMVER", events: [{ introduced: "1.0" }] }])).toEqual(["≥ 1.0"]);
    expect(data.rangesText([{ type: "SEMVER", events: [{ introduced: "0" }, { last_affected: "1.2.3" }] }])).toEqual(["≤ 1.2.3"]);
  });
  test("CSV guards against formulas", () => {
    expect(data.csvCell("=HYPERLINK(1)")).toBe("\"'=HYPERLINK(1)\"");
    expect(data.csvCell('a"b')).toBe('"a""b"');
    expect(data.toCsv(["a", "b"], [[1, null]])).toBe('"a","b"\r\n"1",""\r\n');
  });
  test("guidelines validation returns codes", () => {
    expect(data.validateGuidelines({ blockAt: "P2", note: "x" }, NOW)).toEqual([]);
    const codes = data.validateGuidelines({ blockAt: "P9", extra: 1, ignores: [{ id: "CVE-1", reason: "ok reason", until: "2020-01-01" }, { id: "", reason: "", until: "2099-01-01" }] }, NOW).map((e: { code: string }) => e.code);
    expect(codes).toEqual(["gl.unknownKey", "gl.enum", "gl.ignorePast", "gl.ignoreId", "gl.ignoreReason", "gl.ignoreTooFar"]);
    expect(data.validateGuidelines([], NOW)[0].code).toBe("gl.notObject");
    expect(data.untilProblem(format.isoDay(NOW + 30 * DAY), NOW)).toBeNull();
  });
  test("version order for the axis", () => {
    expect(["1.10.0", "1.2.0", "1.9.9"].sort(data.compareLoose)).toEqual(["1.2.0", "1.9.9", "1.10.0"]);
  });
});

describe("view helpers", () => {
  test("bulk package list parser", async () => {
    const m = await load(resolve(VIEWS, "packages.js"));
    expect(m.parseBulk("npm lodash 4.17.20\n# note\nPyPI:requests@2.25.0\n\nnpm left-pad")).toEqual([
      { ecosystem: "npm", name: "lodash", version: "4.17.20" },
      { ecosystem: "PyPI", name: "requests", version: "2.25.0" },
      { ecosystem: "npm", name: "left-pad", version: null },
    ]);
  });
  test("range text back to bounds for the version axis", async () => {
    const m = await load(resolve(VIEWS, "package.js"));
    expect(m.parseRangeText("≥ 2.0.0, < 2.15.0")).toEqual({ lo: "2.0.0", hi: "2.15.0", hiIncl: false, eq: null });
    expect(m.parseRangeText("≤ 1.2")).toEqual({ lo: null, hi: "1.2", hiIncl: true, eq: null });
    expect(m.parseRangeText("= 3.3.6")).toEqual({ lo: null, hi: null, hiIncl: false, eq: "3.3.6" });
  });
});

test("fmtPercent: values below 1% do not throw (minimum digits never above maximum)", async () => {
  const { fmtPercent } = await load(resolve(LIB, "format.js"));
  expect(fmtPercent(0.004, "en")).toBe("0.40%");
  expect(fmtPercent(0.004, "en", 0)).toBe("0.4%");
  expect(fmtPercent(0.9436, "en")).toBe("94.4%");
  expect(fmtPercent(0, "en")).toBe("0%");
});
