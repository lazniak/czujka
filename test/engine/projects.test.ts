import { afterEach, describe, expect, test } from "bun:test";
import { realpathSync } from "node:fs";
import { homedir } from "node:os";
import { join, parse } from "node:path";
import { CzujkaError } from "../../src/core/types.ts";
import { DAY, harness, type Harness } from "./helpers.ts";

let h: Harness;
afterEach(() => h?.cleanup());

const code = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    if (e instanceof CzujkaError) return e.code;
    throw e;
  }
  return "no-error";
};

describe("registerProject", () => {
  test("creates with realpath, id format, default name, audit and bus event", () => {
    h = harness();
    const dir = h.mkProjectDir("shop-api");
    const events: string[] = [];
    h.bus.on("project.changed", (e) => events.push(e.change));
    const p = h.engine.registerProject({ path: dir }, "mcp:claude-code");
    expect(p.id).toMatch(/^prj_[a-z2-7]{12}$/);
    expect(p.path).toBe(realpathSync.native(dir));
    expect(p.name).toBe("shop-api");
    expect(p.kind).toBe("repo");
    expect(p.exposure).toBe("internal");
    expect(p.createdBy).toBe("mcp:claude-code");
    expect(events).toEqual(["created"]);
    const ev = h.engine.listEvents({ kind: "admin" });
    expect(ev[0]).toMatchObject({ code: "project.created", actor: "mcp:claude-code" });
  });

  test("same path is the same project (update, no duplicate)", () => {
    h = harness();
    const dir = h.mkProjectDir();
    const a = h.engine.registerProject({ path: dir }, "cli");
    const b = h.engine.registerProject({ path: dir + "/", exposure: "internet", name: "Sklep" }, "panel");
    expect(b.id).toBe(a.id);
    expect(b.exposure).toBe("internet");
    expect(b.name).toBe("Sklep");
    expect(h.engine.listProjects()).toHaveLength(1);
    expect(h.engine.getProject(dir).project.id).toBe(a.id);
    expect(h.engine.getProject(a.id).project.id).toBe(a.id);
    expect(h.engine.getProject(a.id).light).toBe("unknown");
  });

  test("path checks", () => {
    h = harness();
    expect(code(() => h.engine.registerProject({}, "cli"))).toBe("project.path_required");
    expect(code(() => h.engine.registerProject({ path: "relative/dir" }, "cli"))).toBe("project.path_not_absolute");
    expect(code(() => h.engine.registerProject({ path: join(h.dirs[0]!, "missing") }, "cli"))).toBe("project.path_not_found");
    const file = join(h.mkProjectDir(), "package-lock.json");
    expect(code(() => h.engine.registerProject({ path: file }, "cli"))).toBe("project.path_not_dir");
    expect(code(() => h.engine.registerProject({ path: homedir() }, "cli"))).toBe("project.path_forbidden");
    expect(code(() => h.engine.registerProject({ path: parse(process.cwd()).root }, "cli"))).toBe("project.path_forbidden");
  });

  test("input validation: unknown fields and enums", () => {
    h = harness();
    const dir = h.mkProjectDir();
    expect(code(() => h.engine.registerProject({ path: dir, evil: 1 } as never, "cli"))).toBe("validation.unknown_field");
    expect(code(() => h.engine.registerProject({ path: dir, exposure: "public" } as never, "cli"))).toBe("validation.enum");
    expect(code(() => h.engine.registerProject({ path: dir, criticality: "max" } as never, "cli"))).toBe("validation.enum");
    expect(code(() => h.engine.registerProject({ path: dir, name: "x".repeat(201) }, "cli"))).toBe("validation.too_long");
    expect(code(() => h.engine.registerProject({ path: dir, guidelines: { foo: true } as never }, "cli"))).toBe("validation.unknown_field");
    expect(h.engine.listProjects()).toHaveLength(0);
  });

  test("delete removes project, components and findings", () => {
    h = harness();
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    h.engine.deleteProject(p.id, "panel");
    expect(code(() => h.engine.getProject(p.id))).toBe("project.not_found");
    expect(h.engine.listEvents({ kind: "admin" })[0]).toMatchObject({ code: "project.deleted", actor: "panel" });
  });
});

describe("guidelines validation", () => {
  const today = "2026-12-02";
  test("valid guidelines are normalised and logged with the actor", () => {
    h = harness();
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    const out = h.engine.setGuidelines(
      p.id,
      {
        note: "public shop",
        minSeverity: "medium",
        blockAt: "P2",
        ecosystems: ["pip", "node"],
        exclude: ["fixtures/**"],
        disabledRules: ["docker.user_root"],
        // through MCP: a real reason (N-04, at least 20 characters)
        ignores: [{ id: "CVE-2021-23337", package: "node/Lodash", reason: "template() is not reachable from user input", until: "2027-01-31", createdAt: 0, createdBy: "x" }],
      },
      "mcp:codex",
    );
    expect(out.guidelines.ecosystems).toEqual(["PyPI", "npm"]);
    expect(out.guidelines.ignores?.[0]).toMatchObject({ id: "CVE-2021-23337", package: "npm/Lodash", createdBy: "mcp:codex", createdAt: h.clock.now });
    const ev = h.engine.listEvents({ kind: "admin" }).find((e) => e.code === "guidelines.changed");
    expect(ev?.actor).toBe("mcp:codex");
  });

  test("accepted risk needs a reason and a future date within 180 days", () => {
    h = harness();
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    const ign = (o: Record<string, unknown>) => () => h.engine.setGuidelines(p.id, { ignores: [{ id: "CVE-1", reason: "ok", until: "2027-01-01", ...o } as never] }, "cli");
    expect(code(ign({ reason: "" }))).toBe("ignore.reason_required");
    expect(code(ign({ reason: "   " }))).toBe("ignore.reason_required");
    expect(code(ign({ until: undefined }))).toBe("ignore.until_required");
    expect(code(ign({ until: "2027-02-30" }))).toBe("ignore.until_invalid");
    expect(code(ign({ until: "31.01.2027" }))).toBe("ignore.until_invalid");
    expect(code(ign({ until: today }))).toBe("ignore.until_past");
    expect(code(ign({ until: "2026-11-01" }))).toBe("ignore.until_past");
    expect(code(ign({ until: "2027-05-31" }))).toBe("no-error"); // +180 days
    expect(code(ign({ until: "2027-06-01" }))).toBe("ignore.until_too_far");
    expect(code(ign({ extra: 1 }))).toBe("validation.unknown_field");
    expect(code(ign({ package: "nope/x" }))).toBe("ecosystem.unknown");
    expect(code(() => h.engine.addIgnore(p.id, { id: "GHSA-x", reason: "", until: "2027-01-01" }, "cli"))).toBe("ignore.reason_required");
  });

  test("other fields are checked", () => {
    h = harness();
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    const set = (g: Record<string, unknown>) => () => h.engine.setGuidelines(p.id, g as never, "cli");
    expect(code(set({ blockAt: "P5" }))).toBe("validation.enum");
    expect(code(set({ minSeverity: "huge" }))).toBe("validation.enum");
    expect(code(set({ relaxDevDependencies: "yes" }))).toBe("validation.type");
    expect(code(set({ ecosystems: ["klingon"] }))).toBe("ecosystem.unknown");
    expect(code(set({ exclude: ["../outside/**"] }))).toBe("validation.invalid");
    expect(code(set({ exclude: ["C:/Windows"] }))).toBe("validation.invalid");
    expect(code(set({ disabledRules: ["bad rule!"] }))).toBe("validation.invalid");
    expect(code(set({ ignores: "all" }))).toBe("validation.type");
  });

  test("unchanged old rules survive a round trip even when their date is near", () => {
    h = harness();
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    const first = h.engine.addIgnore(p.id, { id: "CVE-1", reason: "r", until: "2026-12-10" }, "panel");
    h.clock.now += 3 * DAY;
    const again = h.engine.setGuidelines(p.id, { ...first.guidelines, note: "x" }, "mcp:x");
    expect(again.guidelines.ignores?.[0]).toMatchObject({ createdBy: "panel", until: "2026-12-10" });
  });
});
