// S-13 remainder (fifth review, 6.5): a project folder that vanishes or is swapped while a scan runs is reported as
// what happened (scan.path_refused with reason path_changed, project.path_not_found), never as a generic internal
// error. The scan still fails closed: nothing stored, the gate stays closed.

import { afterEach, describe, expect, test } from "bun:test";
import { CzujkaError } from "../../src/core/types.ts";
import { pathRaceError } from "../../src/core/localpath.ts";
import { requireFolder, UsageError } from "../../src/mcp/tools.ts";
import { comp, harness, type Harness } from "../engine/helpers.ts";

let h: Harness;
afterEach(() => h?.cleanup());

const errno = (code: string) => Object.assign(new Error(`${code}: no such file or directory, stat 'x'`), { code, syscall: "stat" });

describe("pathRaceError", () => {
  test("ENOENT, ENOTDIR and path.changed during a scan become scan.path_refused / path_changed", () => {
    for (const e of [errno("ENOENT"), errno("ENOTDIR"), new CzujkaError("path.changed", 409), new CzujkaError("path.not_found", 404)]) {
      const m = pathRaceError(e, "C:\\p");
      expect(m).toBeInstanceOf(CzujkaError);
      expect(m!.code).toBe("scan.path_refused");
      expect(m!.status).toBe(400);
      expect(m!.data.reason).toBe("path_changed");
    }
  });
  test("other errors are not touched", () => {
    expect(pathRaceError(errno("EACCES"), "C:\\p")).toBeNull();
    expect(pathRaceError(new Error("boom"), "C:\\p")).toBeNull();
    expect(pathRaceError(new CzujkaError("scan.timeout", 504), "C:\\p")).toBeNull();
  });
});

describe("engine: a folder that vanishes during the scan", () => {
  test("a raw ENOENT from the scanner is stored as scan.path_refused, the gate closes, nothing is marked clean", async () => {
    h = harness();
    h.scanner.result = { ...h.scanner.result, components: [comp("left-pad", "1.0.0")], warnings: [] };
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    h.scanner.scanPath = async () => {
      throw errno("ENOENT");
    };
    const s = await h.engine.scanProject(p.id, "cli");
    expect(s).toMatchObject({ status: "error", blocked: true, blockReasons: ["scan.failed"] });
    expect(s.warnings).toEqual([{ code: "scan.failed", detail: "scan.path_refused" }]);
  });
  test("a scanner that reports path.changed gives the same answer", async () => {
    h = harness();
    const p = h.engine.registerProject({ path: h.mkProjectDir() }, "cli");
    h.scanner.scanPath = async () => {
      throw new CzujkaError("path.changed", 409);
    };
    const s = await h.engine.scanProject(p.id, "cli");
    expect(s.warnings).toEqual([{ code: "scan.failed", detail: "scan.path_refused" }]);
    expect(s.blocked).toBe(true);
  });
});

describe("MCP: the folder check", () => {
  const dirStat = (e: unknown) => () => {
    throw e;
  };
  test("a folder that vanished after the path check says so (project.path_not_found), not an internal error", () => {
    for (const code of ["ENOENT", "ENOTDIR"]) {
      try {
        requireFolder("C:\\gone", dirStat(errno(code)));
        throw new Error("no error");
      } catch (e) {
        expect(e).toBeInstanceOf(UsageError);
        expect((e as UsageError).code).toBe("project.path_not_found");
        expect((e as UsageError).message).toContain("Folder not found");
      }
    }
  });
  test("an unreadable folder is a usage error too, other failures stay internal", () => {
    expect(() => requireFolder("C:\\x", dirStat(errno("EACCES")))).toThrow(UsageError);
    expect(() => requireFolder("C:\\x", dirStat(new Error("boom")))).toThrow("boom");
  });
});
