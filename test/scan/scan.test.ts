// scanPath on temporary folders: lockfile precedence, safe walk, refusals, warnings, rules context.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, parse } from "node:path";
import { CzujkaError } from "../../src/core/types.ts";
import { checkConfigFile, scanPath } from "../../src/scan/scan.ts";
import { compileGlob, isIgnored, parseGitignore } from "../../src/scan/glob.ts";
import { walk } from "../../src/scan/walk.ts";
import { createScanner } from "../../src/scan/index.ts";

let base: string;
beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), "czujka-scan-"));
});
afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});

function tree(name: string, files: Record<string, string | Uint8Array>): string {
  const root = join(base, name);
  for (const [rel, content] of Object.entries(files)) {
    const p = join(root, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
  }
  mkdirSync(root, { recursive: true });
  return root;
}

async function rejects(p: Promise<unknown>, code: string) {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(CzujkaError);
    expect((e as CzujkaError).code).toBe(code);
    return;
  }
  throw new Error(`expected ${code}`);
}

describe("scanPath", () => {
  test("lockfile wins over manifest; manifest adds missing packages and flags", async () => {
    const root = tree("prec", {
      "package.json": JSON.stringify({ dependencies: { lodash: "^4.17.0", "only-in-manifest": "^1.0.0" }, devDependencies: { jest: "^29.0.0" }, engines: { node: "18.x" } }),
      "package-lock.json": JSON.stringify({
        lockfileVersion: 1,
        dependencies: { lodash: { version: "4.17.20" }, jest: { version: "29.7.0", dev: true }, chalk: { version: "4.1.2", dev: true } },
      }),
    });
    const r = await scanPath(root);
    const names = r.components.filter((c) => c.ecosystem === "npm").map((c) => `${c.name}@${c.version ?? c.spec} ${c.direct ? "D" : "-"}${c.dev ? "dev" : ""} ${c.sourceFile}`);
    expect(names).toEqual(["chalk@4.1.2 -dev package-lock.json", "jest@29.7.0 Ddev package-lock.json", "lodash@4.17.20 D package-lock.json", "only-in-manifest@^1.0.0 D package.json"]);
    expect(r.components.find((c) => c.name === "nodejs")).toMatchObject({ version: "18", kind: "runtime" });
    expect(r.ecosystems).toEqual(["npm"]);
    expect(r.files).toEqual(["package-lock.json", "package.json"]);
    expect(r.root).toBe(root);
  });

  test("workspace manifests merge into the ancestor lockfile; yarn dev flags come from manifests", async () => {
    const root = tree("ws", {
      "package.json": JSON.stringify({ private: true, workspaces: ["packages/*"], devDependencies: { typescript: "^5.0.0" } }),
      "yarn.lock": '# yarn lockfile v1\n\ntypescript@^5.0.0:\n  version "5.4.5"\n\nleft-pad@^1.3.0:\n  version "1.3.0"\n\nboth@^1.0.0:\n  version "1.0.0"\n',
      "packages/a/package.json": JSON.stringify({ dependencies: { "left-pad": "^1.3.0", both: "^1.0.0" } }),
      "packages/b/package.json": JSON.stringify({ devDependencies: { both: "^1.0.0" } }),
    });
    const r = await scanPath(root);
    const npm = Object.fromEntries(r.components.filter((c) => c.ecosystem === "npm").map((c) => [c.name, `${c.version} ${c.direct ? "D" : "-"}${c.dev ? "dev" : ""} ${c.sourceFile}`]));
    expect(npm).toEqual({ typescript: "5.4.5 Ddev yarn.lock", "left-pad": "1.3.0 D yarn.lock", both: "1.0.0 D yarn.lock" });
    expect(r.warnings.filter((w) => w.code === "lockfile.missing")).toEqual([]);
  });

  test("manifest without lockfile warns and keeps ranges", async () => {
    const root = tree("nolock", { "sub/package.json": JSON.stringify({ dependencies: { express: "^4.0.0", exact: "1.0.0" } }) });
    const r = await scanPath(root);
    expect(r.warnings).toContainEqual({ code: "lockfile.missing", file: "sub/package.json", detail: "1" });
    expect(r.components.find((c) => c.name === "express")).toMatchObject({ version: null, spec: "^4.0.0", sourceFile: "sub/package.json" });
  });

  // Round 2 (N-02 b): installed dependencies and VCS data are skipped blindly; other skipped folders (vendor/, dist/
  // …) are probed by name and the dependency lists in them are read. Before: vendor/ and dist/ were silent.
  // Round 3 (T-05): a .venv is skipped only when it is a real environment (pyvenv.cfg). Round 4 (U-08): probed always.
  test("skips installed dependencies and VCS data, probes build folders, honours exclude globs", async () => {
    const root = tree("skip", {
      "requirements.txt": "flask==2.0.0\n",
      "node_modules/x/package.json": JSON.stringify({ dependencies: { evil: "1.0.0" } }),
      ".git/config/requirements.txt": "gitstuff==1.0\n",
      "vendor/requirements.txt": "vendored==1.0\n",
      "dist/requirements.txt": "dist==1.0\n",
      "dist/assets/app.js": "const password = 'not read by rules in a probed folder';\n",
      ".venv/pyvenv.cfg": "home = /usr/bin\n",
      ".venv/requirements.txt": "venv==1.0\n",
      "examples/requirements.txt": "example==1.0\n",
      "tests/fixtures/requirements.txt": "fixture==1.0\n",
      "build/requirements.txt": "excluded-build==1.0\n",
    });
    const r = await scanPath(root, { exclude: ["examples", "tests/fixtures/**", "build"] });
    // round 4 (U-08): pyvenv.cfg no longer switches the probe of .venv off
    expect(r.components.map((c) => c.name).sort()).toEqual(["dist", "flask", "vendored", "venv"]);
    expect(r.files).not.toContain("dist/assets/app.js");
  });

  test("symbolic links and junctions out of the root are never followed", async () => {
    const outside = tree("outside", { "requirements.txt": "outside-pkg==1.0.0\n" });
    const root = tree("links", { "requirements.txt": "inside==1.0.0\n" });
    let linked = false;
    try {
      symlinkSync(outside, join(root, "jdir"), "junction");
      linked = true;
    } catch {
      // junctions or symlinks not available: the rest of the test still runs
    }
    try {
      symlinkSync(join(outside, "requirements.txt"), join(root, "linked-requirements.txt"), "file");
    } catch {
      // file symlinks need privileges on Windows
    }
    const r = await scanPath(root);
    expect(r.components.map((c) => c.name)).toEqual(["inside"]);
    if (linked) expect(r.files).not.toContain("jdir/requirements.txt");
  });

  test("refusals and missing folders", async () => {
    await rejects(scanPath(join(base, "does-not-exist")), "scan.path_missing");
    const f = join(tree("afile", { "x.txt": "x" }), "x.txt");
    await rejects(scanPath(f), "scan.path_missing");
    await rejects(scanPath(parse(base).root), "scan.path_refused");
    await rejects(scanPath(homedir()), "scan.path_refused");
    await rejects(scanPath(dirname(homedir())), "scan.path_refused");
    await rejects(scanPath(""), "scan.path_missing");
  });

  test("unreadable manifests give manifest.parse_failed, the scan goes on", async () => {
    const root = tree("broken", { "package-lock.json": "{ not json", "Cargo.lock": '[[package]]\nname = "x"\nversion = ', "go.mod": "module x\n\nrequire github.com/a/b v1.0.0\n" });
    const r = await scanPath(root);
    const failed = r.warnings.filter((w) => w.code === "manifest.parse_failed").map((w) => w.file);
    expect(failed.sort()).toEqual(["Cargo.lock", "package-lock.json"]);
    expect(r.components.map((c) => c.name)).toEqual(["github.com/a/b"]);
  });

  test("abort signal stops the scan", async () => {
    const root = tree("abort", { "requirements.txt": "a==1\n" });
    const ac = new AbortController();
    ac.abort();
    await rejects(scanPath(root, { signal: ac.signal }), "scan.aborted");
  });

  test("components are deduplicated across files", async () => {
    const root = tree("dedupe", {
      "a/requirements.txt": "django==4.2.0\n",
      "b/requirements-dev.txt": "Django==4.2.0\n",
      ".nvmrc": "20\n",
      ".tool-versions": "nodejs 20\n",
    });
    const r = await scanPath(root);
    const dj = r.components.filter((c) => c.name === "django");
    expect(dj.length).toBe(1);
    expect(dj[0]).toMatchObject({ direct: true, dev: false, sourceFile: "a/requirements.txt" });
    expect(r.components.filter((c) => c.name === "nodejs").length).toBe(1);
  });

  test("UTF-16 project files are decoded", async () => {
    const xml = '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.3" /></ItemGroup></Project>';
    const body = Buffer.from(xml, "utf16le");
    const root = tree("utf16", { "App.csproj": Buffer.concat([Buffer.from([0xff, 0xfe]), body]) });
    const r = await scanPath(root);
    expect(r.components.map((c) => `${c.name}@${c.version}`)).toEqual(["newtonsoft.json@12.0.3"]);
  });

  test("config rules run with .gitignore context and disabledRules", async () => {
    const root = tree("rules", {
      ".git/HEAD": "ref: refs/heads/main\n",
      ".env": "DATABASE_URL=postgres://localhost/db\n",
      "sub/.env": "X=1\n",
      "sub/.gitignore": ".env\n",
      Dockerfile: "FROM node:latest\nRUN npm ci\n",
    });
    const r = await scanPath(root);
    const ids = r.configHits.map((h) => `${h.ruleId} ${h.file}`);
    expect(ids).toContain("secrets.env_not_ignored .env");
    expect(ids).not.toContain("secrets.env_not_ignored sub/.env");
    expect(ids.some((x) => x.startsWith("docker.") && x.endsWith(" Dockerfile"))).toBe(true);
    const r2 = await scanPath(root, { disabledRules: ["docker", "secrets.env_not_ignored"] });
    expect(r2.configHits.filter((h) => h.ruleId.startsWith("docker.") || h.ruleId === "secrets.env_not_ignored")).toEqual([]);
  });

  test("outside a git repository the .env rule stays quiet", async () => {
    const root = tree("nogit", { ".env": "SECRET_TOKEN=abc\n" });
    const r = await scanPath(root);
    expect(r.configHits.filter((h) => h.ruleId === "secrets.env_not_ignored")).toEqual([]);
  });
});

describe("walk limits", () => {
  test("depth and file limits produce warnings", async () => {
    const root = tree("deep", { "a/b/c/d/requirements.txt": "x==1\n", "one.txt": "", "two.txt": "", "three.txt": "" });
    const deep = await walk(root, { want: () => true, maxDepth: 2 });
    // renamed after the security review (S-08): scan.too_deep -> scan.limit_depth, scan.too_many_files -> scan.limit_files
    expect(deep.warnings.map((w) => w.code)).toContain("scan.limit_depth");
    expect(deep.files.map((f) => f.rel)).not.toContain("a/b/c/d/requirements.txt");
    const many = await walk(root, { want: () => true, maxFiles: 2 });
    expect(many.warnings.map((w) => w.code)).toContain("scan.limit_files");
  });
});

describe("checkConfig", () => {
  test("with content and from disk", async () => {
    const hits = await checkConfigFile("Dockerfile", "FROM ubuntu\nRUN curl -sL https://x.example/install.sh | bash\n");
    expect(hits.map((h) => h.ruleId)).toContain("docker.curl_pipe_shell");
    const root = tree("cc", { "docker-compose.yml": "services:\n  x:\n    image: nginx\n    privileged: true\n" });
    const disk = await checkConfigFile(join(root, "docker-compose.yml"));
    expect(disk.map((h) => h.ruleId)).toContain("compose.privileged");
    await rejects(checkConfigFile(join(root, "missing.yml")), "scan.path_missing");
  });
});

describe("module surface", () => {
  test("createScanner wires every contract method", async () => {
    const core = { log: { debug() {}, info() {}, warn() {}, error() {}, child() { return this; } } } as never;
    const s = createScanner(core);
    expect(s.scheme("pip").id).toBe("pep440");
    expect(s.scheme("unknown-eco").id).toBe("generic");
    expect(s.isAffected("npm", "1.0.0", { ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }], versions: [] }).affected).toBe(true);
    expect(s.rules().length).toBeGreaterThanOrEqual(45);
    const sup = s.supported();
    expect(sup.find((x) => x.pattern === "package-lock.json")).toEqual({ pattern: "package-lock.json", ecosystem: "npm", kind: "lockfile" });
    expect(sup.some((x) => x.kind === "config")).toBe(true);
    const r = await s.scanPath(tree("surface", { "go.mod": "module x\n\ngo 1.22\n" }));
    expect(r.components.map((c) => c.name)).toEqual(["go"]);
  });
});

describe("globs", () => {
  test("exclude globs and gitignore", () => {
    const g = (p: string) => compileGlob(p)!;
    expect(g("examples").test("examples/")).toBe(true);
    expect(g("examples").test("a/examples/")).toBe(true);
    expect(g("/examples").test("a/examples/")).toBe(false);
    expect(g("tests/**").test("tests/a/b.txt")).toBe(true);
    expect(g("**/*.min.js").test("a/b/c.min.js")).toBe(true);
    expect(g("*.lock").test("a/Cargo.lock")).toBe(true);
    const ig = [parseGitignore("", ".env*\n!.env.example\nbuild/\n/secret.txt\n"), parseGitignore("sub", "local.env\n")];
    expect(isIgnored(".env", ig)).toBe(true);
    expect(isIgnored(".env.local", ig)).toBe(true);
    expect(isIgnored(".env.example", ig)).toBe(false);
    expect(isIgnored("a/build/x.js", ig)).toBe(true);
    expect(isIgnored("secret.txt", ig)).toBe(true);
    expect(isIgnored("a/secret.txt", ig)).toBe(false);
    expect(isIgnored("sub/local.env", ig)).toBe(true);
    expect(isIgnored("local.env", ig)).toBe(false);
  });
});
