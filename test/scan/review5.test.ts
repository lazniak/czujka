// Fifth review (docs/research/przeglad-bezpieczenstwa-5.md), scanner side. V-04: a configuration file over the 1 MiB
// limit of the rules was skipped without a warning, so a compose file padded with a comment and "privileged: true"
// gave zero hits, zero warnings and PASS. Real files in a temporary folder through scanPath.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { ScanResult } from "../../src/core/types.ts";
import { isIncomplete, scanPath } from "../../src/scan/index.ts";

let base: string;
beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), "czujka-review5-"));
});
afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});

let n = 0;
function tree(files: Record<string, string>): string {
  const root = join(base, `t${n++}`);
  mkdirSync(root, { recursive: true });
  for (const [rel, content] of Object.entries(files)) {
    const p = join(root, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
  }
  return root;
}
const scan = (files: Record<string, string>) => scanPath(tree(files));
const big = (lines: string) => `# ${"x".repeat(1100 * 1024)}\n${lines}`;
const tooLarge = (r: ScanResult) => r.warnings.filter((w) => w.code === "config.too_large").map((w) => w.file);

describe("V-04: a configuration file too big for the rules is never skipped in silence", () => {
  test("a compose file padded over 1 MiB with privileged: true makes the scan incomplete", async () => {
    const r = await scan({ "docker-compose.yml": big("services:\n  app:\n    image: nginx:1.27\n    privileged: true\n") });
    expect(tooLarge(r)).toEqual(["docker-compose.yml"]);
    expect(isIncomplete(r)).toBe(true);
  });

  test("Dockerfile and workflow over the limit too; the same small files are read by the rules", async () => {
    const r = await scan({ Dockerfile: big("FROM node:22\nUSER root\n"), ".github/workflows/ci.yml": big("on: push\njobs: {}\n") });
    expect(tooLarge(r).sort()).toEqual([".github/workflows/ci.yml", "Dockerfile"]);
    const small = await scan({ "docker-compose.yml": "services:\n  app:\n    image: nginx:1.27\n    privileged: true\n" });
    expect(tooLarge(small)).toEqual([]);
    expect(small.configHits.length).toBeGreaterThan(0);
  });

  test("a big YAML decides by content: a Kubernetes workload closes the gate, an API spec does not (no false alarm)", async () => {
    const k8s = await scan({ "deploy/app.yaml": big("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\n") });
    expect(tooLarge(k8s)).toEqual(["deploy/app.yaml"]);
    const spec = await scan({ "api/openapi.yaml": big("openapi: 3.0.0\ninfo:\n  title: x\n  version: '1'\npaths: {}\n"), "package.json": "{}" });
    expect(tooLarge(spec)).toEqual([]);
    expect(isIncomplete(spec)).toBe(false);
  });

  test("a big source file only the secrets rules would read stays an ordinary skip", async () => {
    const r = await scan({ "src/data.js": big("export const x = 1;\n"), "package.json": "{}" });
    expect(tooLarge(r)).toEqual([]);
    expect(isIncomplete(r)).toBe(false);
  });
});

describe("V-07: a link from a read folder into a skipped one does not hide its dependencies", () => {
  test("src as a junction to node_modules/x with a lockfile: its packages are found", async () => {
    const root = tree({ "package.json": "{}", "node_modules/x/package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "x" }, "node_modules/evil-pkg": { version: "1.0.0" } } }) });
    try {
      symlinkSync(join(root, "node_modules", "x"), join(root, "src"), "junction");
    } catch {
      return; // links not allowed here
    }
    const r = await scanPath(root);
    expect(r.warnings.some((w) => w.code === "scan.reparse_point" && w.file === "src")).toBe(true);
    expect(r.components.map((c) => c.name)).toContain("evil-pkg");
    expect(r.files).toContain("src/package-lock.json");
  });
});
