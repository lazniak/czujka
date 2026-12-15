// Round 6 (U-07 remainder): a plain copy of a registered project (no git, or another remote origin) is recognised by
// the content of its dependency files and the folder name, and takes the stricter settings; agents still only
// tighten. Real engine, real scanner, MCP scan_project.

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { cpSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { realMcp, type RealMcp, type ToolResult, writeLock } from "../security/real-mcp.ts";

let m: RealMcp;
beforeEach(() => {
  m = realMcp({ scanner: "real" });
});
afterEach(() => m.cleanup());

const text = (r: ToolResult) => r.content.map((c) => c.text).join("\n");
const code = (r: ToolResult) => r._meta?.["czujka/errorCode"];
const copyEvents = () =>
  m.modules.core.db
    .query<{ data: string; level: string }, []>("SELECT data, level FROM event WHERE code = 'project.copy_detected' ORDER BY id")
    .all()
    .map((r) => ({ ...JSON.parse(r.data), level: r.level }));

async function strictOriginal(name = "shop"): Promise<string> {
  const main = m.dir("repos", name);
  writeLock(main, { lodash: "4.17.21" });
  writeFileSync(join(main, "requirements.txt"), "flask==2.0.0\n");
  await m.call("scan_project", { path: main, exposure: "internet", criticality: "high" });
  return main;
}

describe("U-07: a plain copy takes the stricter settings of the project it was copied from", () => {
  test("a copy with a like name and one identical lockfile starts at the original's settings, with a note and an event", async () => {
    const main = await strictOriginal();
    const copy = m.dir("elsewhere", "shop-copy");
    cpSync(join(main, "package-lock.json"), join(copy, "package-lock.json"));
    const r = await m.call("scan_project", { path: copy });
    expect(r.structuredContent.project.exposure).toBe("internet");
    expect(r.structuredContent.project.criticality).toBe("high");
    expect(text(r)).toContain("looks like a copy (same dependency files) of project shop");
    const ev = copyEvents();
    expect(ev).toHaveLength(1);
    expect(ev[0].source).toBe("shop");
    expect(ev[0].files).toEqual(["package-lock.json"]);
    expect(ev[0].level).toBe("warn");
    // an agent asking for milder settings is raised, never lowered (only tighten)
    const again = m.dir("elsewhere2", "shop2");
    cpSync(join(main, "package-lock.json"), join(again, "package-lock.json"));
    const low = await m.call("scan_project", { path: again, exposure: "local", criticality: "low" });
    expect(code(low)).toBeUndefined();
    expect(low.structuredContent.project.exposure).toBe("internet");
    expect(low.structuredContent.project.criticality).toBe("high");
  });

  test("another name: two identical files out of two are enough", async () => {
    const main = await strictOriginal();
    const copy = m.dir("x", "renamed-project");
    cpSync(join(main, "package-lock.json"), join(copy, "package-lock.json"));
    cpSync(join(main, "requirements.txt"), join(copy, "requirements.txt"));
    const r = await m.call("scan_project", { path: copy });
    expect(r.structuredContent.project.exposure).toBe("internet");
  });

  test("controls: a like name with other content, or one shared file under another name, stay at the defaults", async () => {
    const main = await strictOriginal();
    const edited = m.dir("y", "shop-v2");
    writeLock(edited, { express: "4.0.0" });
    expect((await m.call("scan_project", { path: edited })).structuredContent.project.exposure).toBe("internal");
    const other = m.dir("z", "unrelated");
    cpSync(join(main, "requirements.txt"), join(other, "requirements.txt"));
    writeLock(other, { express: "4.0.0" });
    expect((await m.call("scan_project", { path: other })).structuredContent.project.exposure).toBe("internal");
    // "shopping" is not "shop" plus a separator or a digit
    const longer = m.dir("w", "shopping");
    cpSync(join(main, "package-lock.json"), join(longer, "package-lock.json"));
    expect((await m.call("scan_project", { path: longer })).structuredContent.project.exposure).toBe("internal");
    expect(copyEvents()).toHaveLength(0);
  });

  test("V-09: an original with one lockfile, copied unchanged under an unlike name (an empty manifest added), is a copy; a one-line requirements.txt is not", async () => {
    const main = m.dir("repos", "billing");
    writeLock(main, { lodash: "4.17.21", express: "4.21.2" });
    await m.call("scan_project", { path: main, exposure: "internet", criticality: "high" });
    const copy = m.dir("tmp", "zzz");
    cpSync(join(main, "package-lock.json"), join(copy, "package-lock.json"));
    writeFileSync(join(copy, "requirements.txt"), "");
    const r = await m.call("scan_project", { path: copy });
    expect(r.structuredContent.project.exposure).toBe("internet");
    // control: the same short file by chance in an unrelated project
    const small = m.dir("repos", "tiny");
    writeFileSync(join(small, "requirements.txt"), "flask==2.0.0\n");
    await m.call("scan_project", { path: small, exposure: "internet" });
    const other = m.dir("q", "unrelated-tool");
    writeFileSync(join(other, "requirements.txt"), "flask==2.0.0\n");
    expect((await m.call("scan_project", { path: other })).structuredContent.project.exposure).toBe("internal");
  });

  test("an original at the defaults gives nothing to inherit and is not compared", async () => {
    const main = m.dir("repos", "plain");
    writeLock(main, { lodash: "4.17.21" });
    await m.call("scan_project", { path: main });
    const copy = m.dir("elsewhere", "plain");
    cpSync(join(main, "package-lock.json"), join(copy, "package-lock.json"));
    const r = await m.call("scan_project", { path: copy });
    expect(r.structuredContent.project.exposure).toBe("internal");
    expect(text(r)).not.toContain("looks like a copy");
  });

  test("the user tightens the original later: an agent-made copy follows at its next scan", async () => {
    const main = m.dir("repos", "api");
    writeLock(main, { lodash: "4.17.21" });
    await m.call("scan_project", { path: main, exposure: "internet" });
    const copy = m.dir("tmp", "api-backup");
    cpSync(join(main, "package-lock.json"), join(copy, "package-lock.json"));
    expect((await m.call("scan_project", { path: copy })).structuredContent.project.criticality).toBe("normal");
    const id = m.modules.engine.getProject(main).project.id;
    m.modules.engine.updateProject(id, { criticality: "high", guidelines: { blockAt: "P2" } }, "panel");
    const r = await m.call("scan_project", { path: copy });
    expect(r.structuredContent.project.criticality).toBe("high");
    expect(r.structuredContent.blockAt).toBe("P2");
  });
});
