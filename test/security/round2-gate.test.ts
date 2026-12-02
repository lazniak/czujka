// Round 2 regressions on the REAL engine (N-03, N-04, N-19): only a human loosens the gate. An agent's MCP calls
// can tighten a project, never lower its exposure or criticality, never accept a malicious package, a P1 finding
// or a configuration rule, and the gate's answer names the real reason it is closed.

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { addAdvisory, addKev, comp, DAY, range, T0 } from "../engine/helpers.ts";
import { HUMAN_ONLY_TEXT, WEAKENING_TEXT } from "../../src/mcp/tools.ts";
import { realMcp, type RealMcp, type ToolResult, writeLock } from "./real-mcp.ts";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const UNTIL = new Date(T0 + 30 * DAY).toISOString().slice(0, 10);
const REASON = "the user said: internal tool only, upgrade planned next sprint";

let m: RealMcp;

function seed(): void {
  const db = m.modules.core.db;
  addAdvisory(db, { id: "MAL-2026-0001", name: "event-stream", versions: ["3.3.6"], malicious: true, summary: "Malicious code in event-stream" });
  addAdvisory(db, { id: "GHSA-crit-crit-crit", name: "express", ranges: range("0", "4.20.0"), severity: "critical", cvss: 9.8, summary: "Critical bug in express" });
  addAdvisory(db, { id: "GHSA-kevv-kevv-kevv", name: "qs", ranges: range("0", "6.10.0"), severity: "high", aliases: ["CVE-2026-1111"], summary: "Exploited bug in qs" });
  addKev(db, "CVE-2026-1111");
  for (let i = 0; i < 7; i++) {
    addAdvisory(db, { id: `GHSA-med${i}-med${i}-med${i}`, name: `pkg-${i}`, ranges: range("0", "2.0.0"), severity: "medium", summary: `Medium bug ${i}` });
  }
}

function useComponents(names: Array<[string, string]>): void {
  m.fakeScanner!.result = { ...m.fakeScanner!.result, components: names.map(([n, v]) => comp(n, v)), warnings: [] };
}

function code(r: ToolResult): unknown {
  return r._meta?.["czujka/errorCode"];
}

function text(r: ToolResult): string {
  return r.content.map((c) => c.text).join("\n");
}

beforeEach(() => {
  m = realMcp({ scanner: "fake" });
  seed();
});
afterEach(() => m.cleanup());

describe("N-03: exposure and criticality only tighten through MCP", () => {
  test("a new project is registered at the defaults or stricter, never local or low", async () => {
    useComponents([["express", "4.0.0"]]);
    const dir = m.dir("shop");
    const r = await m.call("scan_project", { path: dir, exposure: "local", criticality: "low" });
    expect(r.isError).toBe(false);
    const p = m.modules.engine.getProject(dir).project;
    expect(p.exposure).toBe("internal");
    expect(p.criticality).toBe("normal");
    expect(text(r)).toContain("exposure local is below the default: registered as internal");
    expect(text(r)).toContain("criticality low is below the default: registered as normal");
    // critical on an internal project: P2 (local would have made it P3)
    const f = m.modules.engine.listFindings({ projectId: p.id, status: ["open"], limit: 10, offset: 0 }).items;
    expect(f.map((x) => x.priority)).toEqual(["P2"]);
  });

  test("a stricter value is accepted; lowering it back is refused and the gate stays closed", async () => {
    useComponents([["express", "4.0.0"]]);
    const dir = m.dir("api");
    const first = await m.call("scan_project", { path: dir, criticality: "high" });
    expect(first.isError).toBe(false);
    expect(first.structuredContent.blocked).toBe(true); // critical + high criticality = P1
    for (const [i, args] of [{ criticality: "normal" }, { criticality: "low" }, { exposure: "local" }].entries()) {
      const r = await m.call("scan_project", { path: dir, ...args }, `agent-${i}`);
      expect(r.isError).toBe(true);
      expect(code(r)).toBe("guidelines.weakening_refused");
      expect(text(r)).toContain(WEAKENING_TEXT);
    }
    const st = m.modules.engine.getProject(dir);
    expect(st.project.criticality).toBe("high");
    expect(st.project.exposure).toBe("internal");
    expect(st.blocked).toBe(true);
    // up is fine
    const up = await m.call("scan_project", { path: dir, exposure: "internet" });
    expect(up.isError).toBe(false);
    expect(m.modules.engine.getProject(dir).project.exposure).toBe("internet");
    const down = await m.call("scan_project", { path: dir, exposure: "internal" });
    expect(code(down)).toBe("guidelines.weakening_refused");
  });

  test("set_guidelines has no way to lower exposure or criticality", async () => {
    const dir = m.dir("lib");
    useComponents([]);
    await m.call("scan_project", { path: dir, criticality: "high" });
    const r = await m.call("set_guidelines", { project: dir, guidelines: { criticality: "low" } });
    expect(r.isError).toBe(true);
    expect(m.modules.engine.getProject(dir).project.criticality).toBe("high");
  });

  test("gateExemptEcosystems: an agent cannot add an entry, only remove one", async () => {
    const dir = m.dir("ios");
    useComponents([]);
    await m.call("scan_project", { path: dir });
    const add = await m.call("set_guidelines", { project: dir, guidelines: { gateExemptEcosystems: ["CocoaPods"] } });
    expect(add.isError).toBe(true);
    expect(code(add)).toBe("guidelines.weakening_refused");
    expect(text(add)).toContain("gateExemptEcosystems +1");
    const id = m.modules.engine.getProject(dir).project.id;
    // the user sets it in the panel
    m.modules.engine.setGuidelines(id, { gateExemptEcosystems: ["CocoaPods", "JSR"] } as never, "panel");
    const wider = await m.call("set_guidelines", { project: dir, guidelines: { gateExemptEcosystems: ["CocoaPods", "JSR", "npm"] } });
    expect(code(wider)).toBe("guidelines.weakening_refused");
    const narrower = await m.call("set_guidelines", { project: dir, guidelines: { gateExemptEcosystems: ["jsr"] } });
    expect(narrower.isError).toBe(false);
    expect(narrower.structuredContent.guidelines.gateExemptEcosystems).toEqual(["jsr"]);
  });

  test("a folder inside a registered project is a project of its own with the parent's settings, and the parent's gate closes it", async () => {
    useComponents([["express", "4.0.0"]]);
    const parent = m.dir("mono");
    await m.call("scan_project", { path: parent, exposure: "internet", name: "Mono" });
    const sub = m.dir("mono", "packages", "web");
    const r = await m.call("scan_project", { path: sub, exposure: "local", name: "web" });
    // exposure local on the sub-folder would be milder than the parent it lies in: refused
    expect(code(r)).toBe("guidelines.weakening_refused");
    expect(m.modules.engine.listProjects().length).toBe(1);
    // U-01: scanned as a root, registered inside Mono with Mono's settings
    const ok = await m.call("scan_project", { path: sub });
    expect(ok.isError).toBe(false);
    expect(ok.structuredContent.blocked).toBe(true);
    expect(ok.structuredContent.project.name).toBe("web");
    expect(ok.structuredContent.project.exposure).toBe("internet");
    expect(ok.structuredContent.blockReasons).toContain("project.enclosing");
    expect(m.modules.engine.listProjects().length).toBe(2);
    const st = await m.call("project_status", { project: sub });
    expect(st.isError).toBe(false);
    expect(st.structuredContent.blocked).toBe(true);
    expect(st.structuredContent.project.name).toBe("web");
  });

  test("a blocked project inside the folder closes the folder's answer too (project.nested)", async () => {
    useComponents([["event-stream", "3.3.6"]]);
    const outer = m.dir("ws");
    const inner = m.dir("ws", "vendor-app");
    const reg = m.modules.engine.registerProject({ path: inner, kind: "repo", name: "vendor-app", exposure: "internal", criticality: "normal" }, "panel");
    await m.modules.engine.scanProject(reg.id, "panel");
    expect(m.modules.engine.getProject(reg.id).blocked).toBe(true);
    // T-01: the inner project is scanned again in the same call; the fake scanner still sees the malicious package.
    const r = await m.call("scan_project", { path: outer });
    expect(r.isError).toBe(false);
    expect(r.structuredContent.blocked).toBe(true);
    expect(r.structuredContent.blockReasons).toContain("project.nested");
  });
});

describe("N-04: an agent cannot accept what only the user may", () => {
  async function blockedProject(): Promise<string> {
    useComponents([["event-stream", "3.3.6"], ["qs", "6.0.0"], ...Array.from({ length: 7 }, (_, i) => [`pkg-${i}`, "1.0.0"] as [string, string])]);
    const dir = m.dir("app");
    const r = await m.call("scan_project", { path: dir });
    expect(r.structuredContent.blocked).toBe(true);
    return dir;
  }

  test("accept MAL is refused and the gate stays BLOCKED", async () => {
    const dir = await blockedProject();
    for (const id of ["MAL-2026-0001", "mal-2026-0001"]) {
      const r = await m.call("set_guidelines", { project: dir, accept_risk: { id, reason: REASON, until: UNTIL } });
      expect(r.isError).toBe(true);
      expect(code(r)).toBe("risk.needs_human");
      expect(text(r)).toContain(HUMAN_ONLY_TEXT);
    }
    const st = await m.call("project_status", { project: dir });
    expect(st.structuredContent.blocked).toBe(true);
    expect(m.modules.engine.getProject(dir).project.guidelines?.ignores ?? []).toEqual([]);
  });

  test("a P1 finding (KEV) and a configuration rule are refused too", async () => {
    const dir = await blockedProject();
    for (const id of ["GHSA-kevv-kevv-kevv", "CVE-2026-1111", "docker.user_root"]) {
      const r = await m.call("set_guidelines", { project: dir, accept_risk: { id, reason: REASON, until: UNTIL } });
      expect(code(r)).toBe("risk.needs_human");
    }
    expect(m.modules.engine.getProject(dir).project.guidelines?.ignores ?? []).toEqual([]);
  });

  test("a reason of blanks, an unknown id and a guideline change bundled with a refused risk change nothing", async () => {
    const dir = await blockedProject();
    const blank = await m.call("set_guidelines", { project: dir, accept_risk: { id: "GHSA-med0-med0-med0", reason: "                    x", until: UNTIL } });
    expect(code(blank)).toBe("risk.reason_too_short");
    const unknown = await m.call("set_guidelines", { project: dir, accept_risk: { id: "GHSA-none-none-none", reason: REASON, until: UNTIL } });
    expect(code(unknown)).toBe("risk.not_found");
    const bundled = await m.call("set_guidelines", { project: dir, guidelines: { blockAt: "P2" }, accept_risk: { id: "MAL-2026-0001", reason: REASON, until: UNTIL } });
    expect(code(bundled)).toBe("risk.needs_human");
    const p = m.modules.engine.getProject(dir).project;
    expect(p.guidelines?.blockAt ?? "P1").toBe("P1");
    expect(p.guidelines?.ignores ?? []).toEqual([]);
  });

  test("P3 findings: five per project per day, the sixth is refused; the gate stays closed", async () => {
    const dir = await blockedProject();
    for (let i = 0; i < 5; i++) {
      const r = await m.call("set_guidelines", { project: dir, accept_risk: { id: `GHSA-med${i}-med${i}-med${i}`, reason: REASON, until: UNTIL } });
      expect(r.isError).toBe(false);
      expect(r.structuredContent.guidelines.ignores.at(-1).createdBy).toBe("mcp:test-agent");
    }
    // another client name does not reset the count
    const sixth = await m.call("set_guidelines", { project: dir, accept_risk: { id: "GHSA-med5-med5-med5", reason: REASON, until: UNTIL } }, "other-agent");
    expect(code(sixth)).toBe("risk.too_many");
    expect(m.modules.engine.getProject(dir).project.guidelines?.ignores?.length).toBe(5);
    expect(m.modules.engine.getProject(dir).blocked).toBe(true);
    // a day later the agent may record the next one
    m.clock.now += DAY + 60_000;
    const later = await m.call("set_guidelines", { project: dir, accept_risk: { id: "GHSA-med5-med5-med5", reason: REASON, until: new Date(m.clock.now + 30 * DAY).toISOString().slice(0, 10) } });
    expect(later.isError).toBe(false);
  });
});

describe("N-19: the gate's answer names the real reason", () => {
  test("findings", async () => {
    useComponents([["event-stream", "3.3.6"]]);
    const r = await m.call("scan_project", { path: m.dir("a") });
    expect(r.structuredContent.blockReasons).toEqual(["findings"]);
    expect(text(r)).toContain("BLOCKED: open findings at or above P1.");
  });

  test("scan.incomplete: accepting findings will not open the gate", async () => {
    m.fakeScanner!.result = { ...m.fakeScanner!.result, components: [], warnings: [{ code: "manifest.parse_failed", file: "package-lock.json", detail: "json:unexpected_token@3" }] };
    const r = await m.call("scan_project", { path: m.dir("b") });
    expect(r.structuredContent.blocked).toBe(true);
    expect(r.structuredContent.blockReasons).toContain("scan.incomplete");
    expect(text(r)).toContain("BLOCKED: the scan is incomplete (");
    expect(text(r)).toContain("accepting findings will not open the gate");
    expect(text(r)).not.toContain("open findings at or above");
  });

  test("data.missing and check_packages UNKNOWN", async () => {
    m.feeds.feeds = [];
    useComponents([["left-pad", "1.0.0"]]);
    const r = await m.call("scan_project", { path: m.dir("c") });
    expect(r.structuredContent.blocked).toBe(true);
    expect(r.structuredContent.blockReasons).toContain("data.missing");
    expect(text(r)).toContain("BLOCKED: no vulnerability data for");
    const cp = await m.call("check_packages", { packages: [{ ecosystem: "npm", name: "left-pad", version: "1.0.0" }] });
    expect(text(cp)).toContain("UNKNOWN: no data for npm");
  });

  test("real scanner: a broken lockfile closes the gate as incomplete, not as clean", async () => {
    const real = realMcp({ scanner: "real" });
    try {
      const dir = real.dir("broken");
      writeFileSync(join(dir, "package-lock.json"), '{"lockfileVersion": 3, "packages": {');
      const r = await real.call("scan_project", { path: dir });
      expect(r.isError).toBe(false);
      expect(r.structuredContent.blocked).toBe(true);
      expect(r.structuredContent.blockReasons).toContain("scan.incomplete");
      expect(text(r)).toContain("BLOCKED: the scan is incomplete (");
      const ok = real.dir("fine");
      writeLock(ok, { "left-pad": "1.3.0" });
      const clean = await real.call("scan_project", { path: ok });
      expect(clean.structuredContent.blocked).toBe(false);
      expect(text(clean)).toContain("PASS: the commit gate passes");
    } finally {
      real.cleanup();
    }
  });

  test("blockReasons is in the outputSchema of scan_project and project_status", async () => {
    const list = await m.rpc("tools/list", {});
    for (const name of ["scan_project", "project_status"]) {
      const t = list.tools.find((x: any) => x.name === name);
      expect(t.outputSchema.properties.blockReasons).toBeTruthy();
      expect(t.outputSchema.required).toContain("blockReasons");
    }
  });
});
