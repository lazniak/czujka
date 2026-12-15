// MCP tools, prompts and resources: list stability and schemas, every tool call, usage errors,
// neutralisation of hostile advisory text, size limit, audit log.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { createMcp, MAX_RESULT_CHARS } from "../../src/mcp/index.ts";
import { start, type Running } from "../http/fixtures.ts";
import { conforms, inputSchemaProblems, legacy, modern, outsideWrappers } from "./helpers.ts";

let r: Running;
beforeAll(async () => {
  r = await start();
});
afterAll(async () => {
  await r.stop();
});

const ORDER = ["check_packages", "scan_project", "project_status", "list_findings", "search_advisories", "get_advisory", "check_technology", "check_config", "set_guidelines", "system_scan", "czujka_status", "list_orders", "claim_order", "complete_order"];
const WRITES = new Set(["scan_project", "set_guidelines", "system_scan", "claim_order", "complete_order"]);

let toolDefs: any[] = [];
async function call(name: string, args: Record<string, unknown>, id: number | string = name) {
  const res = await modern(r, id, "tools/call", { name, arguments: args });
  expect(res.status).toBe(200);
  return res.json.result as { content: Array<{ type: string; text: string }>; structuredContent?: any; isError: boolean };
}
function okFor(name: string, result: { structuredContent?: any; isError: boolean; content: Array<{ text: string }> }) {
  expect(result.isError).toBe(false);
  const def = toolDefs.find((t) => t.name === name);
  expect(conforms(def.outputSchema, result.structuredContent)).toEqual([]);
  expect(result.content).toHaveLength(1);
  return result;
}

describe("tools/list", () => {
  test("exact order, stable across calls and eras", async () => {
    const a = await modern(r, 1, "tools/list");
    const b = await modern(r, 2, "tools/list");
    const c = await legacy(r, 3, "tools/list", {}, "2025-11-25");
    toolDefs = a.json.result.tools;
    expect(toolDefs.map((t) => t.name)).toEqual(ORDER);
    expect(b.json.result.tools).toEqual(a.json.result.tools);
    expect(c.json.result.tools).toEqual(a.json.result.tools);
  });

  test("schemas: plain JSON Schema, closed objects, no $ref/oneOf; explicit annotations", () => {
    for (const t of toolDefs) {
      expect(t.title.length).toBeGreaterThan(3);
      expect(t.description).toContain("Use when");
      expect(t.name).toMatch(/^[a-z_]{3,40}$/);
      expect(inputSchemaProblems(t.inputSchema)).toEqual([]);
      expect(t.outputSchema.type).toBe("object");
      expect(JSON.stringify(t.outputSchema)).not.toMatch(/\$ref|oneOf|anyOf|allOf/);
      const a = t.annotations;
      for (const k of ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"]) expect(typeof a[k]).toBe("boolean");
      expect(a.openWorldHint).toBe(false);
      expect(a.destructiveHint).toBe(false);
      expect(a.readOnlyHint).toBe(!WRITES.has(t.name));
    }
    const scan = toolDefs.find((t) => t.name === "scan_project").annotations;
    expect(scan).toMatchObject({ readOnlyHint: false, idempotentHint: true });
    expect(toolDefs.find((t) => t.name === "set_guidelines").annotations.idempotentHint).toBe(false);
  });

  test("describe() shows what clients see", () => {
    const d = createMcp(r.fx.modules).describe();
    expect(d.tools.map((t) => t.name)).toEqual(ORDER);
    expect(d.tools.map((t) => t.inputSchema)).toEqual(toolDefs.map((t) => t.inputSchema));
    expect(d.protocolVersions[0]).toBe("2026-07-28");
    expect(d.prompts.map((p) => p.name)).toEqual(["security_review", "before_commit", "add_dependency"]);
    expect(d.resources.map((x) => x.uri)).toEqual(["czujka://status", "czujka://projects", "czujka://guide"]);
  });
});

describe("tools/call: every tool", () => {
  test("check_packages: verdicts, safe version, links, data age", async () => {
    const res = okFor(
      "check_packages",
      await call("check_packages", { packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }, { ecosystem: "pip", name: "requests", version: "2.32.0" }, { ecosystem: "npm", name: "event-stream", version: "3.3.6" }] }),
    );
    const s = res.structuredContent;
    expect(s.verdict).toBe("malicious");
    expect(s.packages.map((p: { verdict: string }) => p.verdict)).toEqual(["vulnerable", "clean", "malicious"]);
    expect(s.packages[1].ecosystem).toBe("PyPI");
    expect(s.packages[0].safeVersion).toBe("4.17.21");
    for (const h of s.packages[0].hits) for (const l of h.links) expect(l.startsWith("https://")).toBe(true);
    const text = res.content[0]!.text;
    expect(text).toContain("MALICIOUS");
    expect(text).toContain("Use 4.17.21 or later");
    expect(text).toContain("Data: oldest feed");
    expect(text).toContain("https://github.com/advisories/");
  });

  test("check_packages: a look-alike name is a hint, never a verdict; a private name is withheld", async () => {
    const res = okFor("check_packages", await call("check_packages", { packages: [{ ecosystem: "npm", name: "crossenv", version: "1.0.0" }, { ecosystem: "npm", name: "@acmee/billing-core", version: "1.0.0" }] }, "look"));
    const s = res.structuredContent;
    expect(s.verdict).toBe("clean");
    expect(s.packages[0].lookalike).toEqual({ name: "cross-env", rule: "separator", distance: 0, withheld: false });
    expect(s.packages[0].codes).toEqual([{ code: "name.lookalike", meaning: expect.stringContaining("typosquatting") }]);
    expect(s.packages[1].lookalike).toEqual({ name: null, rule: "edit", distance: 1, withheld: true });
    const text = res.content[0]!.text;
    expect(text).toContain("- OK npm crossenv@1.0.0");
    expect(text).toContain("Name close to cross-env: confirm this is the package you meant.");
    expect(text).toContain("used in the user's other projects");
    expect(text).not.toContain("@acme/");
    expect(JSON.stringify(s)).not.toContain("@acme/");
  });

  test("scan_project registers an unknown folder and returns the commit gate", async () => {
    const res = okFor("scan_project", await call("scan_project", { path: r.fx.projectDir, exposure: "internet" }));
    expect(res.structuredContent.blocked).toBe(true);
    expect(res.structuredContent.scan.components).toBe(42);
    expect(res.content[0]!.text).toContain("BLOCKED");
    expect(res.content[0]!.text).toContain("P1 1");
    expect(r.fx.calls.some((c) => c === "engine.scanProject:mcp:test-client")).toBe(true);
    expect(r.fx.calls).toContain("engine.updateProject:mcp:test-client");
    const fresh = join(r.fx.home, "work");
    const res2 = okFor("scan_project", await call("scan_project", { path: fresh }, "s2"));
    expect(res2.structuredContent.registered).toBe(true);
    expect(r.fx.calls).toContain("engine.registerProject:mcp:test-client");
  });

  test("project_status by id and by path; minSeverity hides low findings", async () => {
    const byId = okFor("project_status", await call("project_status", { project: "prj_demo00000001" }));
    expect(byId.structuredContent.top.map((f: { ref: string }) => f.ref)).toContain("GHSA-low0-low0-low0");
    const p = r.fx.projects.get("prj_demo00000001")!;
    r.fx.projects.set(p.id, { ...p, guidelines: { minSeverity: "high", reviewBy: { minSeverity: "2027-01-31" } } });
    const byPath = okFor("project_status", await call("project_status", { project: r.fx.projectDir }, "p2"));
    expect(byPath.structuredContent.top.map((f: { ref: string }) => f.ref)).not.toContain("GHSA-low0-low0-low0");
    expect(byPath.structuredContent.hiddenBelowMinSeverity).toBe(1);
    expect(byPath.structuredContent.top.some((f: { kind: string }) => f.kind === "malicious")).toBe(true);
    r.fx.projects.set(p.id, p);
  });

  test("list_findings pages and points to the next offset", async () => {
    const res = okFor("list_findings", await call("list_findings", { project: "prj_demo00000001", limit: 2 }));
    expect(res.structuredContent).toMatchObject({ total: 3, offset: 0, nextOffset: 2, truncated: false });
    expect(res.content[0]!.text).toContain("call again with offset 2");
    expect(res.structuredContent.items[0].action).toContain("Remove event-stream");
  });

  test("search_advisories and get_advisory", async () => {
    const s = okFor("search_advisories", await call("search_advisories", { query: "lodash", severity: ["high"], kev: false }));
    expect(s.structuredContent.items[0].id).toBe("GHSA-aaaa-bbbb-cccc");
    const g = okFor("get_advisory", await call("get_advisory", { id: "CVE-2021-23337" }));
    expect(g.structuredContent.affected[0]).toMatchObject({ name: "lodash", fixed: ["4.17.21"] });
    expect(g.structuredContent.links.every((l: string) => l.startsWith("https://"))).toBe(true);
    expect(JSON.stringify(g.structuredContent)).not.toContain("javascript:");
  });

  test("check_technology", async () => {
    const res = okFor("check_technology", await call("check_technology", { name: "node", version: "16" }));
    expect(res.structuredContent.status).toBe("eol");
    expect(res.content[0]!.text).toContain("END OF LIFE since 2023-09-11");
    expect(res.structuredContent.kev[0].confidence).toBe("needs_review");
  });

  test("check_config: by path and by content, with rule links", async () => {
    const f = join(r.fx.projectDir, "Dockerfile");
    writeFileSync(f, "FROM node:16\nUSER root\n");
    const a = okFor("check_config", await call("check_config", { path: f }));
    expect(a.structuredContent.hits[0]).toMatchObject({ ruleId: "docker.user_root", severity: "high", line: 3, cwe: "CWE-250" });
    expect(a.structuredContent.hits[0].links).toEqual(["https://docs.docker.com/develop/develop-images/instructions/#user"]);
    const b = okFor("check_config", await call("check_config", { filename: ".github/workflows/ci.yml", content: "on: push" }, "c2"));
    expect(b.structuredContent.file).toBe(".github/workflows/ci.yml");
    expect(r.fx.calls).toContain("scanner.checkConfig:content");
  });

  test("set_guidelines merges rules and accepts a risk with an end date", async () => {
    const until = new Date(r.fx.clock.t + 30 * 86_400_000).toISOString().slice(0, 10);
    // The fixture's CVE-2021-23337 is also an alias of the malicious finding: refused, nothing written (N-04).
    const mal = await call("set_guidelines", { project: "prj_demo00000001", guidelines: { blockAt: "P2" }, accept_risk: { id: "CVE-2021-23337", reason: "dev only tool, never shipped to users", until } }, "sg-mal");
    expect(mal.isError).toBe(true);
    expect(mal.content[0]!.text).toContain("Only the user can accept this risk: ask them to do it in the Czujka panel (czujka open).");
    expect(r.fx.calls.some((c) => c.startsWith("engine.addIgnore") || c.startsWith("engine.acceptRisk") || c.startsWith("engine.setGuidelines"))).toBe(false);
    const res = okFor("set_guidelines", await call("set_guidelines", { project: "prj_demo00000001", guidelines: { blockAt: "P2" }, accept_risk: { id: "GHSA-low0-low0-low0", reason: "dev only tool, never shipped to users", until } }));
    expect(res.structuredContent.guidelines.blockAt).toBe("P2");
    expect(res.structuredContent.guidelines.ignores[0]).toMatchObject({ id: "GHSA-low0-low0-low0", until, createdBy: "mcp:test-client" });
    expect(r.fx.calls).toContain("engine.acceptRisk:mcp:test-client:mcp");
  });

  test("S-13: check_config reads files only inside a registered project, never UNC or device paths", async () => {
    const outside = join(r.fx.home, "Dockerfile");
    writeFileSync(outside, "FROM node:16\nUSER root\n");
    const before = r.fx.calls.filter((c) => c === "scanner.checkConfig:file").length;
    const paths = [outside, "\\\\attacker.example\\share\\Dockerfile", "//attacker.example/share/Dockerfile", "\\\\?\\C:\\Windows\\win.ini", "\\\\.\\pipe\\x", join(r.fx.projectDir, "..", "..", "Dockerfile")];
    for (const [i, path] of paths.entries()) {
      const res = await call("check_config", { path }, `cc-${i}`);
      expect(res.isError).toBe(true);
      expect(res.structuredContent).toBeUndefined();
    }
    expect(r.fx.calls.filter((c) => c === "scanner.checkConfig:file").length).toBe(before);
  });

  test("S-13: scan_project and project_status refuse UNC paths before touching the file system", async () => {
    const cases: Array<[string, Record<string, string>]> = [
      ["scan_project", { path: "\\\\attacker.example\\share\\repo" }],
      ["project_status", { project: "\\\\attacker.example\\share\\repo" }],
      ["scan_project", { path: "//attacker.example/share/repo" }],
    ];
    for (const [i, [tool, args]] of cases.entries()) {
      const res = await call(tool, args, `unc-${i}`);
      expect(res.isError).toBe(true);
      expect(res.content[0]!.text).toMatch(/local|network|UNC|not found|Unknown/i);
    }
  });

  test("S-09: set_guidelines refuses every way of weakening the gate", async () => {
    const count = () => r.fx.calls.filter((c) => c.startsWith("engine.setGuidelines")).length;
    const before = count();
    const weak: Array<Record<string, unknown>> = [{ blockAt: "never" }, { blockAt: "P1" }, { minSeverity: "critical" }, { exclude: ["**"] }, { disabledRules: ["docker.user_root"] }, { relaxDevDependencies: true }];
    // Current gate for this test: P2 with dev dependencies counted fully.
    await call("set_guidelines", { project: "prj_demo00000001", guidelines: { blockAt: "P2", relaxDevDependencies: false } }, "w-setup");
    const setup = count();
    expect(setup).toBe(before + 1);
    for (const [i, g] of weak.entries()) {
      const res = await call("set_guidelines", { project: "prj_demo00000001", guidelines: g }, `w-${i}`);
      expect(res.isError).toBe(true);
      expect(res.content[0]!.text).toContain("This weakens the project's gate. Ask the user to change it in the Czujka panel.");
    }
    expect(count()).toBe(setup);
    // Tightening and notes pass.
    const ok = await call("set_guidelines", { project: "prj_demo00000001", guidelines: { blockAt: "P3", note: "strict" } }, "tighten");
    expect(ok.isError).toBe(false);
  });

  test("system_scan and czujka_status", async () => {
    const s = okFor("system_scan", await call("system_scan", {}));
    expect(s.structuredContent.project.kind).toBe("system");
    const st = okFor("czujka_status", await call("czujka_status", {}));
    expect(st.structuredContent.version).toBe("0.0.1a");
    expect(st.structuredContent.feeds.map((f: { id: string }) => f.id)).toEqual(["osv:npm", "kev"]);
    expect(st.content[0]!.text).toContain("nothing about your projects leaves this machine");
    expect(st.content[0]!.text).toContain("kev error (feed.http_error)");
  });
});

describe("usage errors come back as isError with a hint", () => {
  test("unknown ecosystem", async () => {
    const res = await call("check_packages", { packages: [{ ecosystem: "cobol", name: "x" }] });
    expect(res.isError).toBe(true);
    expect(res.structuredContent).toBeUndefined();
    expect(res.content[0]!.text).toContain("Unknown ecosystem: cobol");
    expect(res.content[0]!.text).toContain("npm, PyPI");
  });

  test("invalid arguments against the input schema", async () => {
    const a = await call("check_packages", {});
    expect(a.isError).toBe(true);
    expect(a.content[0]!.text).toContain("packages is required");
    const b = await call("list_findings", { limit: 1000, bogus: 1 }, "b");
    expect(b.content[0]!.text).toContain("limit must be <= 200");
    expect(b.content[0]!.text).toContain("bogus is not a known parameter");
  });

  test("unknown project, relative path, missing folder, both config modes", async () => {
    expect((await call("project_status", { project: "prj_nope" })).content[0]!.text).toContain("Call scan_project");
    expect((await call("scan_project", { path: "relative/dir" }, "x1")).content[0]!.text).toContain("absolute");
    expect((await call("scan_project", { path: join(r.fx.home, "missing") }, "x2")).content[0]!.text).toContain("Folder not found");
    expect((await call("check_config", { path: "/x", filename: "Dockerfile", content: "x" }, "x3")).isError).toBe(true);
    expect((await call("check_config", {}, "x4")).isError).toBe(true);
    expect((await call("check_config", { filename: "../etc/passwd", content: "x" }, "x5")).isError).toBe(true);
    expect((await call("get_advisory", { id: "GHSA-none-none-none" }, "x6")).content[0]!.text).toContain("No advisory");
  });

  test("accept_risk beyond 180 days is refused", async () => {
    const far = new Date(r.fx.clock.t + 400 * 86_400_000).toISOString().slice(0, 10);
    const res = await call("set_guidelines", { project: "prj_demo00000001", accept_risk: { id: "X", reason: "because the user said so in chat", until: far } });
    expect(res.isError).toBe(true);
    expect(res.content[0]!.text).toContain("180 days");
  });

  test("unknown tool and malformed params are protocol errors", async () => {
    const res = await modern(r, 1, "tools/call", { name: "rm_rf", arguments: {} });
    expect(res.json.error.code).toBe(-32602);
    const res2 = await modern(r, 2, "tools/call", { name: "czujka_status", arguments: "x" });
    expect(res2.json.error.code).toBe(-32602);
  });
});

describe("untrusted advisory text", () => {
  test("cannot close the delimiter or smuggle instructions outside it", async () => {
    const res = await call("check_packages", { packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }] });
    const text = res.content[0]!.text;
    const all = text + JSON.stringify(res.structuredContent);
    expect(text).toContain("<untrusted_advisory_text>");
    expect(outsideWrappers(text)).not.toContain("ignore previous");
    expect(outsideWrappers(text)).not.toMatch(/untrusted_advisory_text>/);
    // N-15: inside our quotes every angle bracket is ‹ or ›, so nothing there reads as a tag.
    expect(text).toContain("‹/untrusted_advisory_text›");
    expect(all).not.toMatch(/[‮\u0007​]/);
    // fullwidth lookalike is normalised, then escaped
    expect(all).not.toContain("＜");
    // every wrapper in the structured data is balanced and holds no live tag
    const summaries: string[] = res.structuredContent.packages[0].hits.map((h: { summary: string }) => h.summary);
    for (const s of summaries) {
      expect(s.startsWith("<untrusted_advisory_text>")).toBe(true);
      expect(s.endsWith("</untrusted_advisory_text>")).toBe(true);
      const inner = s.slice("<untrusted_advisory_text>".length, -"</untrusted_advisory_text>".length);
      expect(inner).not.toMatch(/<\s*\/?\s*untrusted/i);
      expect(Array.from(inner).length).toBeLessThanOrEqual(1200 + 20);
    }
  });

  test("detail length follows mcp.maxDetailChars", async () => {
    const res = await call("get_advisory", { id: "GHSA-aaaa-bbbb-cccc" });
    const d: string = res.structuredContent.details;
    expect(Array.from(d).length).toBeLessThanOrEqual(1200 + 60);
  });
});

describe("size limit", () => {
  test("500 packages with long advisories are cut to the limit with a hint", async () => {
    const packages = Array.from({ length: 500 }, (_, i) => ({ ecosystem: "npm", name: `big-${i}`, version: "1.0.0" }));
    const res = await call("check_packages", { packages });
    expect(res.isError).toBe(false);
    const size = res.content.reduce((n, c) => n + c.text.length, 0) + JSON.stringify(res.structuredContent).length;
    expect(size).toBeLessThanOrEqual(MAX_RESULT_CHARS);
    expect(res.structuredContent.truncated).toBe(true);
    expect(res.structuredContent.total).toBe(500);
    expect(res.structuredContent.packages.length).toBeLessThan(500);
    expect(res.content[0]!.text).toContain("call again with the remaining packages");
  });
});

describe("older protocol versions", () => {
  test("2025-03-26 gets the JSON as a second text block, no structuredContent", async () => {
    const res = await legacy(r, 1, "tools/call", { name: "czujka_status", arguments: {} }, "2025-03-26");
    const out = res.json.result;
    expect(out.structuredContent).toBeUndefined();
    expect(out.content).toHaveLength(2);
    expect(JSON.parse(out.content[1].text).version).toBe("0.0.1a");
  });

  test("2025-06-18 gets structuredContent and one text block", async () => {
    const res = await legacy(r, 1, "tools/call", { name: "czujka_status", arguments: {} }, "2025-06-18");
    expect(res.json.result.structuredContent.version).toBe("0.0.1a");
    expect(res.json.result.content).toHaveLength(1);
    expect(res.json.result.resultType).toBeUndefined();
  });
});

describe("audit log", () => {
  test("every call is logged with the client name, tool and time; no arguments", async () => {
    await call("check_packages", { packages: [{ ecosystem: "npm", name: "secret-internal-pkg", version: "1.0.0" }] }, "audit");
    const rows = r.fx.modules.core.db.query<{ actor: string; code: string; data: string }, []>("SELECT actor, code, data FROM event WHERE kind = 'mcp' ORDER BY id DESC LIMIT 1").all();
    expect(rows[0]!.actor).toBe("mcp:test-client");
    expect(rows[0]!.code).toBe("mcp.tool_call");
    const data = JSON.parse(rows[0]!.data);
    expect(data).toMatchObject({ tool: "check_packages", outcome: "ok", packages: 1 });
    expect(typeof data.ms).toBe("number");
    expect(rows[0]!.data).not.toContain("secret-internal-pkg");
    const scan = r.fx.modules.core.db.query<{ data: string }, []>("SELECT data FROM event WHERE kind = 'mcp' AND data LIKE '%scan_project%' LIMIT 1").get();
    expect(JSON.parse(scan!.data).project).toBeDefined();
    expect(scan!.data).not.toContain(r.fx.projectDir.replace(/\\/g, "\\\\"));
  });
});

describe("prompts and resources", () => {
  test("prompts/list and prompts/get", async () => {
    const l = await modern(r, 1, "prompts/list");
    expect(l.json.result.prompts.map((p: { name: string }) => p.name)).toEqual(["security_review", "before_commit", "add_dependency"]);
    const g = await modern(r, 2, "prompts/get", { name: "add_dependency", arguments: { name: "left-pad", ecosystem: "npm" } });
    expect(g.json.result.messages[0].content.text).toContain('"left-pad"');
    const miss = await modern(r, 3, "prompts/get", { name: "add_dependency", arguments: { name: "x" } });
    expect(miss.json.error.code).toBe(-32602);
    const unknown = await modern(r, 4, "prompts/get", { name: "nope" });
    expect(unknown.json.error.code).toBe(-32602);
  });

  test("resources: list, read, templates, not found per era", async () => {
    const l = await modern(r, 1, "resources/list");
    expect(l.json.result.resources.map((x: { uri: string }) => x.uri)).toEqual(["czujka://status", "czujka://projects", "czujka://guide"]);
    const guide = await modern(r, 2, "resources/read", { uri: "czujka://guide" });
    expect(guide.json.result.contents[0]).toMatchObject({ uri: "czujka://guide", mimeType: "text/markdown" });
    expect(guide.json.result.contents[0].text).toContain("# Czujka");
    expect(guide.json.result.cacheScope).toBe("private");
    const st = await modern(r, 3, "resources/read", { uri: "czujka://status" });
    expect(JSON.parse(st.json.result.contents[0].text).version).toBe("0.0.1a");
    const pr = await legacy(r, 4, "resources/read", { uri: "czujka://projects" }, "2025-11-25");
    expect(JSON.parse(pr.json.result.contents[0].text).projects.length).toBeGreaterThan(0);
    expect((await modern(r, 5, "resources/templates/list")).json.result.resourceTemplates).toEqual([]);
    expect((await modern(r, 6, "resources/read", { uri: "file:///etc/passwd" })).json.error.code).toBe(-32602);
    expect((await legacy(r, 7, "resources/read", { uri: "file:///etc/passwd" }, "2025-11-25")).json.error.code).toBe(-32002);
  });
});
