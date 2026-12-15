// Security review 4 (przeglad-bezpieczenstwa-4.md), the scanner part: U-03, U-04, U-08, U-09, U-10, U-12, U-13,
// U-19, U-20, U-22, U-26, U-27. Each attack of the report on real files in a temporary folder through scanPath, and
// the ordinary projects that must not get a false alarm. Nothing here touches the network or the installed Czujka.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { ScanResult } from "../../src/core/types.ts";
import { parseYaml } from "../../src/scan/formats/yaml.ts";
import { checkConfigFile, isIncomplete, runRules, scanPath } from "../../src/scan/index.ts";

let base: string;
beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), "czujka-round4-"));
});
// The folder holds a tree of more than 5000 folders: removing it takes seconds on Windows, more under load.
afterAll(() => {
  rmSync(base, { recursive: true, force: true });
}, 120_000);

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
const codes = (r: ScanResult) => r.warnings.map((w) => `${w.code}${w.file ? " " + w.file : ""}${w.detail ? " " + w.detail : ""}`);
const comp = (r: ScanResult, name: string) => r.components.find((c) => c.name === name);
const MALICIOUS_LOCK = JSON.stringify({
  name: "x",
  lockfileVersion: 3,
  packages: { "": { name: "x", dependencies: { "event-stream": "3.3.6" } }, "node_modules/event-stream": { version: "3.3.6" } },
});
const hasEventStream = (r: ScanResult) => r.components.some((c) => c.ecosystem === "npm" && c.name === "event-stream");
const EVIL_MEMBER = JSON.stringify({ name: "m", dependencies: { "event-stream": "3.3.6" } });
const WIN_OR_MAC = process.platform === "win32" || process.platform === "darwin";

describe("U-22: YAML aliases and merge keys cannot blow up a parse", () => {
  /** Eight levels of ten aliases, then an alias as a key: 10^8 nodes when expanded. */
  const aliasKeyBomb = () => {
    let s = "a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n";
    for (let i = 1; i <= 7; i++) s += `a${i}: &a${i} [${Array(10).fill(`*a${i - 1}`).join(", ")}]\n`;
    return s + "m: { *a7 : 1 }\nservices:\n  web:\n    image: nginx:1.25\n";
  };
  /** A pnpm-lock.yaml of about 460 KB where every map merges the previous one ("<<"): quadratic copying. */
  const mergeChain = () => {
    let s = "lockfileVersion: '9.0'\nbase: &k0\n  p0: 1\n";
    for (let i = 1; s.length < 460_000; i++) s += `k${i}: &k${i}\n  <<: *k${i - 1}\n  p${i}: 1\n`;
    return s + "packages:\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-x}\n";
  };

  for (const [label, file, text] of [
    ["docker-compose.yml with an alias as a key", "docker-compose.yml", aliasKeyBomb()],
    ["pnpm-lock.yaml with a 460 KB chain of <<", "pnpm-lock.yaml", mergeChain()],
  ] as const) {
    test(`${label}: manifest.parse_failed in under a second, no memory growth`, async () => {
      const root = tree({ [file]: text });
      const rss = process.memoryUsage().rss;
      let gap = 0;
      let last = performance.now();
      const timer = setInterval(() => {
        const now = performance.now();
        gap = Math.max(gap, now - last);
        last = now;
      }, 5);
      const t = performance.now();
      const r = await scanPath(root);
      const took = performance.now() - t;
      clearInterval(timer);
      expect(r.warnings.find((w) => w.file === file)).toMatchObject({ code: "manifest.parse_failed", detail: "yaml:too_many_nodes" });
      expect(isIncomplete(r)).toBe(true);
      expect(took).toBeLessThan(1000);
      expect(gap).toBeLessThan(1000);
      expect(process.memoryUsage().rss - rss).toBeLessThan(300 * 1024 * 1024);
    });
  }

  test("a map key must be a scalar; an alias bomb used as a value is refused too", () => {
    expect(() => parseYaml("a: &a [1, 2]\nm: { *a : 1 }\n")).toThrow("non_scalar_key");
    let s = "a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n";
    for (let i = 1; i <= 9; i++) s += `a${i}: &a${i} [${Array(10).fill(`*a${i - 1}`).join(", ")}]\n`;
    expect(() => parseYaml(s + "m: *a9\n")).toThrow("too_many_nodes");
    // ordinary anchors and merges still work
    expect(parseYaml("base: &b {image: x}\nweb:\n  <<: *b\n  ports: [80]\nkey: { *s : 1 }\ns0: &s name\n")).toBeTruthy();
    expect(parseYaml("d: &d {a: 1}\ne:\n  <<: *d\n  b: 2\n")).toEqual({ d: { a: "1" }, e: { a: "1", b: "2" } });
  });
});

describe("U-03: -r and -c the scanner does not read close the gate", () => {
  test("-r ../outside (with a malicious package there), C:/x, a URL, a UNC path: incomplete, nothing outside read", async () => {
    const parent = tree({ "outside/reqs.txt": "evil-pkg==1.0\n", "proj/x.txt": "" });
    for (const line of ["-r ../outside/reqs.txt", "-r C:/x.txt", "-r https://example.invalid/reqs.txt", "-r \\\\127.0.0.1\\c$\\x.txt", "--requirement=/etc/x.txt", "-c ../outside/reqs.txt", "-c https://example.invalid/c.txt", "-r ${HOME}/x.txt", "-r missing.txt"]) {
      writeFileSync(join(parent, "proj", "requirements.txt"), `flask==2.0.0\n${line}\n`);
      const t = performance.now();
      const r = await scanPath(join(parent, "proj"));
      expect(performance.now() - t).toBeLessThan(2000);
      expect(r.warnings.filter((w) => w.code === "manifest.include_missing").length).toBe(1);
      expect(isIncomplete(r)).toBe(true);
      expect(comp(r, "evil-pkg")).toBeUndefined();
    }
  });

  test("ordinary includes: -r and -c inside the project, no warning; a constraints file adds no packages", async () => {
    const r = await scan({ "requirements.txt": "-r requirements/base.txt\n-c constraints.txt\nflask\n", "requirements/base.txt": "django==4.2.0\n", "constraints.txt": "flask==2.0.0\nevil-pkg==1.0\n" });
    expect(r.warnings.filter((w) => w.code.startsWith("manifest."))).toEqual([]);
    expect(r.components.map((c) => c.name).sort()).toEqual(["django", "flask"]);
    expect(isIncomplete(r)).toBe(false);
  });
});

describe("U-04: setup.py and setup.cfg", () => {
  const evil = (r: ScanResult) => isIncomplete(r) && codes(r).some((c) => c.startsWith("manifest.unsupported setup."));
  test("class A (declaration invisible to a text reader): incomplete", async () => {
    expect(evil(await scan({ "setup.py": 'from setuptools import setup\nsetup(name="a", **{"install" "_requires": ["evil-pkg"]})\n' }))).toBe(true);
    expect(evil(await scan({ "setup.py": 'import json\nfrom setuptools import setup\nsetup(**json.load(open("cfg.json")))\n', "cfg.json": '{"install_requires": ["evil-pkg"]}' }))).toBe(true);
    expect(evil(await scan({ "setup.cfg": "[options]\ninstall-requires = evil-pkg\n" }))).toBe(true);
    expect(evil(await scan({ "setup.cfg": "[options]\nInstall_Requires = evil-pkg\n" }))).toBe(true);
    expect(evil(await scan({ "setup.cfg": "[options]\nｉnstall_requires = evil-pkg\n" }))).toBe(true);
  });

  test("class B (literal names next to a requirements.txt named in a comment): incomplete", async () => {
    const req = { "requirements.txt": "requests==2.31.0\n" };
    expect(evil(await scan({ ...req, "setup.py": '# deps: requirements.txt\nfrom setuptools import setup\nsetup(install_requires=["requests[socks]", "evil-pkg"])\n' }))).toBe(true);
    expect(evil(await scan({ ...req, "setup.py": '# deps: requirements.txt\nfrom setuptools import setup\nsetup(install_requires=["requests"], setup_requires=["evil-pkg"])\n' }))).toBe(true);
    expect(evil(await scan({ ...req, "setup.py": 'from setuptools import setup\nsetup(install_requires=["requests"] + ["evil-pkg"])\n' }))).toBe(true);
    expect(evil(await scan({ ...req, "setup.py": 'from setuptools import setup\nsetup(ｉnstall_requires=["evil-pkg"])\n' }))).toBe(true);
  });

  test("a lockfile without its manifest, or without a name setup.py lists, does not cover", async () => {
    const uv = 'version = 1\n\n[[package]]\nname = "requests"\nversion = "2.31.0"\nsource = { registry = "https://pypi.org/simple" }\n';
    expect(evil(await scan({ "setup.py": 'from setuptools import setup\nsetup(install_requires=["requests"])\n', "uv.lock": uv }))).toBe(true);
    expect(evil(await scan({ "setup.py": 'from setuptools import setup\nsetup(install_requires=["requests", "evil-pkg"])\n', "uv.lock": uv, "pyproject.toml": '[project]\nname = "x"\ndynamic = ["dependencies"]\n' }))).toBe(true);
  });

  // no false alarm in ordinary projects
  test("Poetry project with poetry.lock and a setup.py stub: clean", async () => {
    const r = await scan({
      "pyproject.toml": '[tool.poetry]\nname = "x"\nversion = "0.1.0"\n\n[tool.poetry.dependencies]\npython = "^3.11"\nrequests = "^2.31"\n\n[build-system]\nrequires = ["poetry-core"]\nbuild-backend = "poetry.core.masonry.api"\n',
      "poetry.lock": '[[package]]\nname = "requests"\nversion = "2.31.0"\n\n[[package]]\nname = "poetry-core"\nversion = "1.9.0"\n',
      "setup.py": '#!/usr/bin/env python\n"""Shim for old pip."""\nimport setuptools\n\nif __name__ == "__main__":\n    setuptools.setup()\n',
    });
    expect(isIncomplete(r)).toBe(false);
    expect(comp(r, "requests")?.version).toBe("2.31.0");
  });

  test("clean project: pyproject.toml with a static list next to a setup.py with arguments", async () => {
    const r = await scan({ "pyproject.toml": '[project]\nname = "x"\nversion = "1.0"\ndependencies = ["flask>=2.0"]\n', "setup.py": 'from setuptools import setup, Extension\nsetup(ext_modules=[Extension("x", ["x.c"])])\n' });
    expect(isIncomplete(r)).toBe(false);
  });

  test("uv project with uv.lock and a setup.py that lists literal names: clean", async () => {
    const r = await scan({
      "pyproject.toml": '[project]\nname = "x"\nversion = "1.0"\ndynamic = ["dependencies"]\n',
      "setup.py": 'from setuptools import setup\nsetup(install_requires=["requests[socks]>=2"])\n',
      "uv.lock": 'version = 1\n\n[[package]]\nname = "x"\nversion = "1.0"\nsource = { editable = "." }\ndependencies = [{ name = "requests" }]\n\n[[package]]\nname = "requests"\nversion = "2.31.0"\nsource = { registry = "https://pypi.org/simple" }\n',
    });
    expect(isIncomplete(r)).toBe(false);
  });
});

describe("U-08: no file switches the probe of a skipped folder off; separate checkouts are named", () => {
  test("empty pyvenv.cfg, empty go.mod, composer.json {}, empty conda-meta, empty composer.lock, mix.lock alone: found", async () => {
    expect(hasEventStream(await scan({ ".venv/pyvenv.cfg": "", ".venv/app/package-lock.json": MALICIOUS_LOCK }))).toBe(true);
    expect(hasEventStream(await scan({ "go.mod": "", "vendor/app/package-lock.json": MALICIOUS_LOCK }))).toBe(true);
    expect(hasEventStream(await scan({ "composer.json": "{}", "vendor/app/package-lock.json": MALICIOUS_LOCK }))).toBe(true);
    expect(hasEventStream(await scan({ ".venv/conda-meta/history": "", ".venv/app/package-lock.json": MALICIOUS_LOCK }))).toBe(true);
    expect(hasEventStream(await scan({ "composer.lock": '{"packages":[]}', "vendor/a/b/package-lock.json": MALICIOUS_LOCK }))).toBe(true);
    expect(hasEventStream(await scan({ "mix.lock": "%{}\n", "deps/app/package-lock.json": MALICIOUS_LOCK }))).toBe(true);
  });

  test("a Composer package folder counts as described only when composer.lock names it", async () => {
    const lock = '{"packages":[{"name":"monolog/monolog","version":"3.5.0"}]}';
    const named = await scan({ "composer.lock": lock, "vendor/monolog/monolog/package-lock.json": MALICIOUS_LOCK });
    expect(hasEventStream(named)).toBe(false);
    const other = await scan({ "composer.lock": lock, "vendor/evil/pkg/package-lock.json": MALICIOUS_LOCK });
    expect(hasEventStream(other)).toBe(true);
  });

  test("a submodule-like .git file in vendor/ (no repository around it): read, and named (scan.nested_repo)", async () => {
    // review 5 (U-08 rest): no .git around, so the pointer leads nowhere: a foreign repository copied in, read
    const r = await scan({ "vendor/lib/.git": "gitdir: ../../.git/modules/lib\n", "vendor/lib/package-lock.json": MALICIOUS_LOCK });
    expect(codes(r)).toContain("scan.nested_repo vendor/lib vendored");
    expect(hasEventStream(r)).toBe(true);
    // with a repository around it the same pointer is a submodule: probed by name, also read
    const s = await scan({ ".git/HEAD": "ref: refs/heads/main\n", "vendor/lib/.git": "gitdir: ../../.git/modules/lib\n", "vendor/lib/package-lock.json": MALICIOUS_LOCK });
    expect(codes(s)).toContain("scan.nested_repo vendor/lib submodule");
    expect(hasEventStream(s)).toBe(true);
  });

  // no false alarm
  test("Go project with vendor/ (go mod vendor) and go.sum: clean", async () => {
    const r = await scan({
      "go.mod": "module x\n\ngo 1.22\n\nrequire github.com/a/b v1.0.0\n",
      "go.sum": "github.com/a/b v1.0.0 h1:x=\ngithub.com/a/b v1.0.0/go.mod h1:y=\n",
      "vendor/modules.txt": "# github.com/a/b v1.0.0\n## explicit\ngithub.com/a/b\n",
      "vendor/github.com/a/b/b.go": "package b\n",
      "vendor/gopkg.in/yaml.v3/yaml.go": "package yaml\n",
    });
    expect(isIncomplete(r)).toBe(false);
    expect(r.warnings).toEqual([]);
    expect(r.components.map((c) => c.name)).toContain("github.com/a/b");
  });

  test("npm project with package-lock.json and node_modules: clean", async () => {
    const files: Record<string, string> = {
      "package.json": JSON.stringify({ dependencies: { lodash: "^4.17.21" } }),
      "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { lodash: "^4.17.21" } }, "node_modules/lodash": { version: "4.17.21" } } }),
    };
    for (let i = 0; i < 30; i++) files[`node_modules/p${i}/package.json`] = EVIL_MEMBER;
    const r = await scan(files);
    expect(r.warnings).toEqual([]);
    expect(r.components.map((c) => c.name)).toEqual(["lodash"]);
  });

  test("repository with .claude/worktrees/x holding a hand-written .git file: read (a real worktree is not)", async () => {
    // review 5 (U-08 rest): the pointer has no git back link, so it is not a worktree; real worktrees made by
    // `git worktree add` are passed over (test/scan/nested-repo.test.ts)
    const r = await scan({ "package.json": JSON.stringify({ dependencies: { lodash: "4.17.21" } }), ".claude/worktrees/x/.git": "gitdir: ../../../.git/worktrees/x\n", ".claude/worktrees/x/package-lock.json": MALICIOUS_LOCK });
    expect(codes(r)).toEqual(["scan.nested_repo .claude/worktrees/x vendored"]);
    expect(isIncomplete(r)).toBe(false);
    expect(hasEventStream(r)).toBe(true);
  });
});

describe("U-09: every workspace pattern is expanded or reported", () => {
  const member = { "dist/a/b/c/package.json": EVIL_MEMBER };
  for (const pattern of ["*/a/b/c", "**", "dist/**", "packages/../dist/a/b/c"]) {
    test(`workspaces ["${pattern}"] reaching dist/a/b/c: read`, async () => {
      expect(hasEventStream(await scan({ "package.json": JSON.stringify({ workspaces: [pattern] }), ...member }))).toBe(true);
    });
  }

  test('workspaces ["{dist,src}/a/b/c"]: not expanded, incomplete', async () => {
    const r = await scan({ "package.json": JSON.stringify({ workspaces: ["{dist,src}/a/b/c"] }), ...member });
    expect(codes(r)).toContain("scan.skipped_dir_not_probed . ref:package.json");
    expect(isIncomplete(r)).toBe(true);
  });

  test.if(WIN_OR_MAC)('workspaces ["DIST/a/b/c"] on a case-insensitive disk: read', async () => {
    expect(hasEventStream(await scan({ "package.json": JSON.stringify({ workspaces: ["DIST/a/b/c"] }), ...member }))).toBe(true);
  });

  test("pnpm-workspace.yaml, Cargo and uv members into skipped folders; members outside the root are counted", async () => {
    expect(hasEventStream(await scan({ "package.json": "{}", "pnpm-workspace.yaml": "packages:\n  - '*/a/b/c'\n", ...member }))).toBe(true);
    const cargo = await scan({ "Cargo.toml": '[workspace]\nmembers = ["*/x"]\n', "target/x/Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n\n[dependencies]\nevil-crate = "=6.6.6"\n' });
    expect(comp(cargo, "evil-crate")?.version).toBe("6.6.6");
    const uv = await scan({ "pyproject.toml": '[project]\nname = "r"\ndependencies = []\n\n[tool.uv.workspace]\nmembers = ["*/m"]\n', "build/m/pyproject.toml": '[project]\nname = "m"\ndependencies = ["evil-pkg==1.0"]\n' });
    expect(comp(uv, "evil-pkg")?.version).toBe("1.0");
    const outsideMembers: Array<Record<string, string>> = [{ "package.json": JSON.stringify({ workspaces: ["../outside"] }) }, { "Cargo.toml": '[workspace]\nmembers = ["../outside"]\n' }, { "pyproject.toml": '[project]\nname = "r"\n\n[tool.uv.workspace]\nmembers = ["../outside"]\n' }];
    for (const files of outsideMembers) {
      const r = await scan(files);
      expect(codes(r).some((c) => c.includes("manifest.partial") && c.includes("outside:1"))).toBe(true);
      expect(isIncomplete(r)).toBe(true);
    }
  });

  test("exclude still silences a member a workspace pattern points to", async () => {
    const r = await scanPath(tree({ "package.json": JSON.stringify({ workspaces: ["dist/**"] }), ...member }), { exclude: ["dist/a/b/c/package.json"] });
    expect(hasEventStream(r)).toBe(false);
  });
});

describe("U-10: a workspace glob cannot stop the event loop", () => {
  test('"dist/*a*a*a*a*a*a*a*a*a*b" over twenty 120-character folder names: no gap over 100 ms', async () => {
    const files: Record<string, string> = { "package.json": JSON.stringify({ workspaces: [`dist/${"*a".repeat(9)}*b`] }) };
    for (let i = 0; i < 20; i++) files[`dist/${"a".repeat(117)}${String(i).padStart(3, "0")}/x.txt`] = "";
    const root = tree(files);
    let gap = 0;
    let last = performance.now();
    const timer = setInterval(() => {
      const now = performance.now();
      gap = Math.max(gap, now - last);
      last = now;
    }, 5);
    const t = performance.now();
    const r = await scanPath(root);
    clearInterval(timer);
    expect(performance.now() - t).toBeLessThan(2000);
    expect(gap).toBeLessThan(100);
    expect(r.components).toEqual([]);
  });
});

describe("U-12: Python, three more silent passes", () => {
  test("dynamic dependencies with the setuptools backend and an empty [tool.poetry.dependencies]: incomplete", async () => {
    const r = await scan({ "pyproject.toml": '[project]\nname = "x"\ndynamic = ["dependencies"]\n\n[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n\n[tool.poetry.dependencies]\n' });
    expect(codes(r)).toContain("manifest.unsupported pyproject.toml pyproject.toml:dynamic");
    expect(isIncomplete(r)).toBe(true);
  });

  test("[build-system] requires gives components (build tools, dev)", async () => {
    const r = await scan({ "pyproject.toml": '[project]\nname = "x"\ndependencies = []\n\n[build-system]\nrequires = ["evil-build==1.0"]\nbuild-backend = "setuptools.build_meta"\n' });
    expect(comp(r, "evil-build")).toMatchObject({ ecosystem: "PyPI", version: "1.0", dev: true });
  });

  test("-e ../out2 next to an EMPTY poetry.lock: still incomplete (pip never reads a lockfile)", async () => {
    const r = await scan({ "requirements.txt": "-e ../out2\n", "poetry.lock": "" });
    expect(codes(r)).toContain("manifest.partial requirements.txt outside:1");
    expect(isIncomplete(r)).toBe(true);
  });
});

describe("U-13: npm, Maven: dependencies that were installed but unseen", () => {
  test("peerDependencies give components (an optional peer does not)", async () => {
    const r = await scan({ "package.json": JSON.stringify({ peerDependencies: { "evil-peer": "^1.0.0", opt: "^1" }, peerDependenciesMeta: { opt: { optional: true } } }) });
    expect(comp(r, "evil-peer")).toMatchObject({ spec: "^1.0.0" });
    expect(comp(r, "opt")).toBeUndefined();
  });

  test('"lib": "../outside" is a folder outside the root, not a GitHub shorthand', async () => {
    const r = await scan({ "package.json": JSON.stringify({ dependencies: { lib: "../outside", self: "./libs/self" } }), "libs/self/package.json": "{}" });
    expect(codes(r)).toContain("manifest.partial package.json outside:1");
    expect(comp(r, "lib")).toBeUndefined();
    expect(isIncomplete(r)).toBe(true);
  });

  test("overrides, resolutions and pnpm.overrides give components", async () => {
    const r = await scan({ "package.json": JSON.stringify({ overrides: { "evil-a": "1.0.0", parent: { "evil-b": "2.0.0" } }, resolutions: { "**/evil-c": "3.0.0", "@s/x/@s/evil-d": "4.0.0" }, pnpm: { overrides: { "a>evil-e": "5.0.0", gone: "-" } } }) });
    for (const [name, v] of [["evil-a", "1.0.0"], ["evil-b", "2.0.0"], ["evil-c", "3.0.0"], ["@s/evil-d", "4.0.0"], ["evil-e", "5.0.0"]]) expect(comp(r, name!)?.version).toBe(v!);
    expect(comp(r, "gone")).toBeUndefined();
  });

  test("pom.xml: scope=system gives a component; a coordinate from an unresolved property makes the scan incomplete", async () => {
    const pom = (dep: string) => `<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>a</artifactId><version>1</version><dependencies>${dep}</dependencies></project>`;
    const sys = await scan({ "pom.xml": pom("<dependency><groupId>org.evil</groupId><artifactId>evil</artifactId><version>1.0</version><scope>system</scope><systemPath>${basedir}/lib/evil.jar</systemPath></dependency>") });
    expect(comp(sys, "org.evil:evil")).toMatchObject({ spec: "direct:file" });
    const prop = await scan({ "pom.xml": pom("<dependency><groupId>${evil.group}</groupId><artifactId>evil</artifactId><version>1.0</version></dependency>") });
    expect(codes(prop)).toContain("manifest.partial pom.xml unnamed:1");
  });

  test("pom.xml <modules> in a skipped folder is read", async () => {
    const r = await scan({ "pom.xml": "<project><modules><module>build/m</module></modules></project>", "build/m/pom.xml": "<project><dependencies><dependency><groupId>org.evil</groupId><artifactId>evil</artifactId><version>6.6.6</version></dependency></dependencies></project>" });
    expect(comp(r, "org.evil:evil")?.version).toBe("6.6.6");
  });
});

describe("U-19, U-20: skipped folders and links are not silent", () => {
  test("dist/app/Dockerfile is checked by the config rules", async () => {
    const r = await scan({ "dist/app/Dockerfile": "FROM node:18\nUSER root\nCMD node x.js\n", "dist/app/main.js": "const password = 'x';\n" });
    expect(r.configHits.some((h) => h.file === "dist/app/Dockerfile")).toBe(true);
    expect(r.files).not.toContain("dist/app/main.js");
  });

  test("a link to a folder outside the root gives scan.link_outside (incomplete)", async () => {
    const outside = tree({ "requirements.txt": "outside-pkg==1.0\n" });
    const root = tree({ "requirements.txt": "inside==1.0\n" });
    try {
      symlinkSync(outside, join(root, "sub"), "junction");
    } catch {
      return; // links not available here
    }
    const r = await scanPath(root);
    expect(codes(r)).toContain("scan.link_outside sub outside");
    expect(isIncomplete(r)).toBe(true);
    expect(comp(r, "outside-pkg")).toBeUndefined();
  });

  test("requirements.txt with another index: manifest.custom_registry (informational, host only)", async () => {
    const r = await scan({ "requirements.txt": "--index-url https://user:s3cretPass@pypi.corp.example/simple\nflask==2.0.0\n" });
    expect(codes(r)).toContain("manifest.custom_registry requirements.txt index-url:pypi.corp.example");
    expect(JSON.stringify(r)).not.toContain("s3cretPass");
    expect(isIncomplete(r)).toBe(false);
  });
});

describe("U-26: a rule that fails is reported, not swallowed", () => {
  test("main.tf nested 100,000 levels deep with a hard-coded secret: the secret is still found", async () => {
    const tf = 'variable "db_password" {\n  default = "Zq8vN3kLp2Xw9TmR"\n}\n' + "x {\n".repeat(100_000);
    const r = await scan({ "main.tf": tf });
    expect(r.configHits.map((h) => h.ruleId)).toContain("terraform.hardcoded_secret");
    expect(r.warnings.filter((w) => w.code === "rule.crashed")).toEqual([]);
  });

  test("a file over the rule limit reports rule.crashed through onError (runRules and checkConfigFile)", async () => {
    const big = "a".repeat(64 * 1024 * 1024 + 1);
    const seen: string[] = [];
    expect(runRules("Dockerfile", big, { onError: (id) => seen.push(id) })).toEqual([]);
    await checkConfigFile("Dockerfile", big, undefined, (id) => seen.push(id));
    expect(seen).toEqual(["*:too_large", "*:too_large"]);
  });
});

describe("ScanResult.dirs: the folders whose listing was read (engine freshness check, U-06)", () => {
  test("root, walked and probed folders and workspace listings; node_modules and .git inside are not", async () => {
    const r = await scan({
      "package.json": JSON.stringify({ workspaces: ["build/*"] }),
      "src/a/x.ts": "",
      "dist/app/package-lock.json": MALICIOUS_LOCK,
      "build/m/package.json": "{}",
      "node_modules/x/package.json": "{}",
      ".git/objects/x": "",
    });
    expect(r.dirs).toEqual(expect.arrayContaining(["", "src", "src/a", "dist", "dist/app", "build", "build/m"]));
    expect(r.dirs!.some((d) => d.startsWith("node_modules") || d.startsWith(".git"))).toBe(false);
    expect(r.dirsTruncated).toBe(false);
    expect(r.dirs![0]).toBe("");
  });

  test("cut at 5000 folders, shallow ones kept", async () => {
    const files: Record<string, string> = {};
    for (let i = 0; i < 5010; i++) files[`d${i}/x.txt`] = "";
    const r = await scan(files);
    expect(r.dirs).toHaveLength(5000);
    expect(r.dirsTruncated).toBe(true);
    expect(r.dirs![0]).toBe("");
  }, 60_000);
});

describe("U-27: credentials never leave a rule or a component", () => {
  test("image, dependency URL and trusted-host with a password", async () => {
    const r = await scan({
      Dockerfile: "FROM user:hunter2SecretZQ@registry.example.com/app:latest\n",
      "docker-compose.yml": "services:\n  web:\n    image: user:hunter2SecretZQ@registry.example.com/app\n",
      "package.json": JSON.stringify({ dependencies: { x: "git+https://user:hunter2SecretZQ@example.com/x.git", y: "http://user:hunter2SecretZQ@example.com/y.tgz" } }),
      "requirements.txt": "--trusted-host user:hunter2SecretZQ@pypi.corp.example\nz @ https://user:hunter2SecretZQ@example.com/z-1.0.tar.gz\n",
    });
    expect(r.configHits.length).toBeGreaterThan(0);
    expect(JSON.stringify(r)).not.toContain("hunter2SecretZQ");
  });
});
