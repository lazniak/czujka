// Security review 3 (docs/research/przeglad-bezpieczenstwa-3.md), T-03, T-04, T-05: each attack from the report on
// real files in a temporary folder through scanPath, and the ordinary projects that must not get a false alarm.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { ScanResult } from "../../src/core/types.ts";
import { isAffected, isIncomplete, scanPath } from "../../src/scan/index.ts";

let base: string;
beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), "czujka-round3-"));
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
const codes = (r: ScanResult) => r.warnings.map((w) => `${w.code}${w.file ? " " + w.file : ""}${w.detail ? " " + w.detail : ""}`);
const comp = (r: ScanResult, name: string) => r.components.find((c) => c.name === name);
/** A malicious-package record: every version of the package (introduced "0", no end). */
const MAL = { ranges: [{ type: "ECOSYSTEM" as const, events: [{ introduced: "0" }] }], versions: [] as string[] };

/** npm v3 lockfile with event-stream@3.3.6 (the known malicious release). */
const MALICIOUS_LOCK = JSON.stringify({
  name: "x",
  lockfileVersion: 3,
  packages: { "": { name: "x", dependencies: { "event-stream": "3.3.6" } }, "node_modules/event-stream": { version: "3.3.6" } },
});
const hasEventStream = (r: ScanResult) => r.components.some((c) => c.ecosystem === "npm" && c.name === "event-stream");

describe("T-03: a manifest the scanner cannot read is covered only by a file that carries its dependencies", () => {
  // the five attacks of the report: each one gave status ok, zero warnings
  test("setup.py install_requires=['evil-pkg'] next to an empty requirements-docs.txt: incomplete", async () => {
    const r = await scan({ "setup.py": 'from setuptools import setup\nsetup(name="x", install_requires=["evil-pkg"])\n', "requirements-docs.txt": "" });
    expect(codes(r)).toContain("manifest.unsupported setup.py setup.py");
    expect(isIncomplete(r)).toBe(true);
  });

  test("setup.py alone: incomplete (unchanged)", async () => {
    const r = await scan({ "setup.py": 'from setuptools import setup\nsetup(install_requires=["evil-pkg"])\n' });
    expect(isIncomplete(r)).toBe(true);
  });

  test("setup.cfg install_requires = evil-pkg next to requirements-dev.txt with pytest: incomplete", async () => {
    const r = await scan({ "setup.cfg": "[options]\ninstall_requires =\n    evil-pkg\n", "requirements-dev.txt": "pytest==8.0\n" });
    expect(codes(r)).toContain("manifest.unsupported setup.cfg setup.cfg");
    expect(isIncomplete(r)).toBe(true);
  });

  test('Gemfile gem "evilgem" next to a Gemfile.lock without gems: incomplete', async () => {
    const r = await scan({ Gemfile: 'source "https://rubygems.org"\ngem "evilgem"\n', "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n\nBUNDLED WITH\n   2.4.10\n" });
    expect(codes(r)).toContain("manifest.unsupported Gemfile gemfile");
    expect(isIncomplete(r)).toBe(true);
  });

  test("pyproject.toml dynamic = ['dependencies'] with the list in deps.txt: incomplete", async () => {
    const r = await scan({ "pyproject.toml": '[project]\nname = "x"\ndynamic = ["dependencies"]\n', "deps.txt": "evil-pkg==1.0\n" });
    expect(codes(r)).toContain("manifest.unsupported pyproject.toml pyproject.toml:dynamic");
    expect(isIncomplete(r)).toBe(true);
  });

  // variants: a stale or unrelated lockfile, a requirements file named but not carrying the literal list
  test("a lockfile that lacks a name the manifest shows does not cover it", async () => {
    const gem = await scan({
      Gemfile: 'source "https://rubygems.org"\ngem "rack"\ngem "evilgem"\n',
      "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.6)\n\nDEPENDENCIES\n  rack\n  evilgem\n",
    });
    expect(isIncomplete(gem)).toBe(true);
    const py = await scan({ "setup.py": 'setup(install_requires=["evil-pkg"])\n', "uv.lock": 'version = 1\n\n[[package]]\nname = "flask"\nversion = "2.0.0"\nsource = { registry = "https://pypi.org/simple" }\n' });
    expect(isIncomplete(py)).toBe(true);
    const named = await scan({ "setup.py": 'reqs = open("requirements.txt").read().split()\nsetup(install_requires=["evil-pkg"])\n', "requirements.txt": "flask==2.0.0\n" });
    expect(isIncomplete(named)).toBe(true);
    const mix = await scan({ "mix.exs": 'defp deps do\n  [{:plug, "~> 1.14"}, {:evil, "~> 0.1"}]\nend\n', "mix.lock": '%{\n  "plug": {:hex, :plug, "1.14.0", "x", [:mix], [], "hexpm", "y"},\n}\n' });
    expect(isIncomplete(mix)).toBe(true);
  });

  test("pyproject.toml dynamic dependencies from a file setuptools names are read", async () => {
    const r = await scan({
      "pyproject.toml": '[project]\nname = "x"\ndynamic = ["dependencies"]\n\n[tool.setuptools.dynamic]\ndependencies = {file = ["deps.txt"]}\n',
      "deps.txt": "evil-pkg==1.0\n",
    });
    expect(comp(r, "evil-pkg")).toMatchObject({ ecosystem: "PyPI", version: "1.0", sourceFile: "deps.txt" });
    expect(isIncomplete(r)).toBe(false);
  });

  // round 4 (U-04): setup.py is never read, so it always says so unless a lockfile or a static pyproject.toml covers
  // it; a requirements file named in the text no longer covers (the text proves nothing)
  test("setup.py with arguments that could carry dependencies and nothing covering it is incomplete", async () => {
    // round 6: an extension build with no dependency keyword, no ** and no exec declares nothing (real repositories)
    const ext = await scan({ "setup.py": 'from setuptools import setup, Extension\nsetup(name="x", python_requires=">=3.8", ext_modules=[Extension("x", ["x.c"])])\n' });
    expect(codes(ext)).not.toContain("manifest.unsupported setup.py setup.py");
    const r = await scan({ "setup.py": 'from setuptools import setup, Extension\nkw = load()\nsetup(name="x", ext_modules=[Extension("x", ["x.c"])], **kw)\n' });
    expect(codes(r)).toContain("manifest.unsupported setup.py setup.py");
    const named = await scan({ "setup.py": 'from setuptools import setup\nsetup(install_requires=open("requirements.txt").read().splitlines())\n', "requirements.txt": "flask==2.0.0\n" });
    expect(isIncomplete(named)).toBe(true);
    expect(comp(named, "flask")?.version).toBe("2.0.0");
  });

  test("setup.cfg install_requires = file: requirements.txt is not covered by the file it names", async () => {
    const r = await scan({ "setup.cfg": "[options]\ninstall_requires = file: requirements.txt\n", "requirements.txt": "flask==2.0.0\n" });
    expect(isIncomplete(r)).toBe(true);
  });

  test("setup.cfg with tool settings only is not a dependency list", async () => {
    const r = await scan({ "setup.cfg": "[flake8]\nmax-line-length = 120\n\n[tool:pytest]\naddopts = -q\n\n[metadata]\nname = x\n" });
    expect(r.warnings).toEqual([]);
  });

  test("clean Python project: pyproject.toml with an explicit list, setup.py shim, uv.lock", async () => {
    const r = await scan({
      "pyproject.toml": '[project]\nname = "x"\nversion = "1.0"\ndependencies = ["flask>=2.0"]\n',
      "setup.py": "from setuptools import setup\nsetup()\n",
      "uv.lock": 'version = 1\n\n[[package]]\nname = "flask"\nversion = "2.0.0"\nsource = { registry = "https://pypi.org/simple" }\n',
    });
    expect(isIncomplete(r)).toBe(false);
    expect(comp(r, "flask")?.version).toBe("2.0.0");
  });

  test("Rails-like Gemfile: platform gems, path gems and git gems are matched against the lock", async () => {
    const r = await scan({
      Gemfile: 'source "https://rubygems.org"\ngem "rails", "~> 7.0"\ngem "tzinfo-data", platforms: %i[ windows jruby ]\nplatforms :jruby do\n  gem "jruby-openssl"\nend\ngem "mine", path: "engines/mine"\ngem "forked", git: "https://github.com/x/forked.git"\ngroup :development do\n  gem "debug"\nend\n',
      "Gemfile.lock":
        "GIT\n  remote: https://github.com/x/forked.git\n  revision: abc\n  specs:\n    forked (1.0.0)\n\nPATH\n  remote: engines/mine\n  specs:\n    mine (0.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    debug (1.9.0)\n    rails (7.0.4)\n\nPLATFORMS\n  x86_64-linux\n\nDEPENDENCIES\n  debug\n  forked!\n  jruby-openssl\n  mine!\n  rails (~> 7.0)\n  tzinfo-data\n",
    });
    expect(codes(r).filter((c) => c.startsWith("manifest."))).toEqual([]);
    expect(isIncomplete(r)).toBe(false);
  });
});

describe("T-04: a dependency from outside the registry gives a component or an incomplete scan", () => {
  // the four attacks of the report: each one gave comps=0, warn=[]
  const attacks: Array<[string, string, string]> = [
    ["name @ URL", "evil-pkg @ https://example.invalid/evil_pkg-1.0.tar.gz\n", "direct:url"],
    ["-e git+…#egg=", "-e git+https://example.invalid/x.git#egg=evil-pkg\n", "direct:git"],
    ["wheel URL", "https://example.invalid/evil_pkg-1.0-py3-none-any.whl\n", "direct:url"],
    ["local wheel", "./wheels/evil_pkg-1.0-py3-none-any.whl\n", "direct:file"],
  ];
  for (const [label, line, spec] of attacks) {
    test(`requirements.txt ${label}: evil-pkg without version, a malicious record matches it`, async () => {
      const r = await scan({ "requirements.txt": line });
      const c = comp(r, "evil-pkg");
      expect(c).toMatchObject({ ecosystem: "PyPI", version: null, spec, direct: true });
      // the engine passes version ?? spec: a record for every version is confirmed
      expect(isAffected("PyPI", c!.version ?? c!.spec ?? null, MAL)).toMatchObject({ affected: true, confidence: "confirmed" });
    });
  }

  test("a reference without a readable name makes the scan incomplete; -e . does not", async () => {
    const r = await scan({ "requirements.txt": "git+https://example.invalid/x.git\nhttps://example.invalid/download?id=1\n-e .\nflask==2.0.0\n" });
    expect(codes(r)).toContain("manifest.partial requirements.txt unnamed:2");
    expect(isIncomplete(r)).toBe(true);
    const self = await scan({ "requirements.txt": "-e .\n.\nflask==2.0.0\n", "pyproject.toml": '[project]\nname = "x"\ndependencies = ["flask"]\n' });
    expect(isIncomplete(self)).toBe(false);
    expect(codes(self).filter((c) => c.startsWith("manifest."))).toEqual([]);
  });

  test("a local folder outside the root is incomplete, inside it is scanned on its own", async () => {
    const out = await scan({ "app/requirements.txt": "-e ../../elsewhere\n" });
    expect(codes(out)).toContain("manifest.partial app/requirements.txt outside:1");
    const inside = await scan({ "requirements.txt": "-e ./libs/core\n", "libs/core/pyproject.toml": '[project]\nname = "core"\ndependencies = ["evil-pkg"]\n' });
    expect(comp(inside, "evil-pkg")?.sourceFile).toBe("libs/core/pyproject.toml");
    expect(isIncomplete(inside)).toBe(false);
  });

  test("pyproject.toml, Pipfile and Poetry: git, url, file sources keep the name", async () => {
    const r = await scan({
      "a/pyproject.toml": '[project]\nname = "a"\ndependencies = ["evil-a @ git+https://example.invalid/a.git"]\n\n[tool.poetry.dependencies]\nevil-b = { git = "https://example.invalid/b.git" }\nevil-c = { url = "https://example.invalid/c-1.0.tar.gz" }\n',
      "b/Pipfile": '[packages]\nevil-d = { git = "https://example.invalid/d.git" }\nevil-e = { file = "https://example.invalid/e-1.0.tar.gz" }\nmine = { path = ".", editable = true }\n',
      "c/poetry.lock": '[[package]]\nname = "evil-f"\nversion = "1.0"\n\n[package.source]\ntype = "git"\nurl = "https://example.invalid/f.git"\nreference = "main"\nresolved_reference = "abc"\n',
      "d/Pipfile.lock": JSON.stringify({ _meta: {}, default: { "evil-g": { git: "https://example.invalid/g.git", ref: "abc" } }, develop: {} }),
    });
    for (const name of ["evil-a", "evil-b", "evil-c", "evil-d", "evil-e", "evil-f", "evil-g"]) expect(comp(r, name)).toMatchObject({ ecosystem: "PyPI", version: null });
    expect(comp(r, "evil-b")?.spec).toBe("direct:git");
    expect(comp(r, "evil-c")?.spec).toBe("direct:url");
    expect(isIncomplete(r)).toBe(false);
  });

  test("npm, Cargo, RubyGems, Hex, Pub: git and tarball sources keep the name, lockfiles too", async () => {
    const r = await scan({
      "web/package.json": JSON.stringify({ dependencies: { "evil-git": "git+https://example.invalid/e.git", "evil-gh": "github:x/evil", "evil-tar": "https://example.invalid/e.tgz", "evil-short": "x/evil" } }),
      "rs/Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n\n[dependencies]\nevil-crate = { git = "https://example.invalid/c.git" }\n',
      "rs/Cargo.lock": '[[package]]\nname = "evil-crate"\nversion = "0.1.0"\nsource = "git+https://example.invalid/c.git#abc"\n',
      "rb/Gemfile.lock": "GIT\n  remote: https://example.invalid/g.git\n  revision: abc\n  specs:\n    evilgem (1.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n\nDEPENDENCIES\n  evilgem!\n",
      "ex/mix.lock": '%{\n  "evil_hex": {:git, "https://example.invalid/h.git", "abc", []},\n}\n',
      "dart/pubspec.lock": 'packages:\n  evil_pub:\n    dependency: "direct main"\n    source: git\n    version: "0.1.0"\n',
    });
    for (const name of ["evil-git", "evil-gh", "evil-tar", "evil-short", "evil-crate", "evilgem", "evil_hex", "evil_pub"]) expect(comp(r, name)?.version ?? null).toBeNull();
    for (const name of ["evil-git", "evil-gh", "evil-tar", "evil-short", "evil-crate", "evilgem", "evil_hex", "evil_pub"]) expect(comp(r, name)).toBeDefined();
  });

  test("npm local folders: outside the root without a lockfile is incomplete, with package-lock.json it is not", async () => {
    const pj = JSON.stringify({ dependencies: { shared: "file:../../shared" } });
    expect(isIncomplete(await scan({ "app/package.json": pj }))).toBe(true);
    // round 4 (U-12): the lockfile must list packages; an empty one covers nothing
    const lock = (pkgs: Record<string, unknown>) => JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { shared: "file:../../shared" } }, ...pkgs } });
    const locked = await scan({ "app/package.json": pj, "app/package-lock.json": lock({ "node_modules/shared": { resolved: "../../shared", link: true }, "node_modules/left-pad": { version: "1.3.0" } }) });
    expect(isIncomplete(locked)).toBe(false);
    expect(isIncomplete(await scan({ "app/package.json": pj, "app/package-lock.json": lock({}) }))).toBe(true);
  });
});

describe("T-05: skipped folders follow one rule", () => {
  // the attacks of the report (lockfile with event-stream@3.3.6)
  test("vendor/a/b/package-lock.json without go.mod: found (level 3)", async () => {
    expect(hasEventStream(await scan({ "vendor/a/b/package-lock.json": MALICIOUS_LOCK }))).toBe(true);
  });

  test("venv/app/requirements.txt that is not a virtual environment: found", async () => {
    const r = await scan({ "venv/app/requirements.txt": "evil-pkg==1.0\n" });
    expect(comp(r, "evil-pkg")?.version).toBe("1.0");
  });

  test(".worktrees/x/package-lock.json and .claude/worktrees/x/package-lock.json that are not checkouts: found", async () => {
    expect(hasEventStream(await scan({ ".worktrees/x/package-lock.json": MALICIOUS_LOCK }))).toBe(true);
    expect(hasEventStream(await scan({ ".claude/worktrees/x/package-lock.json": MALICIOUS_LOCK }))).toBe(true);
    expect(hasEventStream(await scan({ ".codex/worktrees/x/a/package-lock.json": MALICIOUS_LOCK }))).toBe(true);
  });

  // round 4 (U-08): mix.exs and go.mod no longer switch the probe off; only node_modules and the like stay unlisted
  test("mix.exs + deps/x/package-lock.json, go.mod + vendor/a/b/package-lock.json: found; node_modules/x: not listed", async () => {
    const mix = await scan({ "mix.exs": "defmodule X do\nend\n", "mix.lock": "%{\n}\n", "deps/x/package-lock.json": MALICIOUS_LOCK });
    expect(hasEventStream(mix)).toBe(true);
    const go = await scan({ "go.mod": "module x\n\ngo 1.22\n", "vendor/a/b/package-lock.json": MALICIOUS_LOCK });
    expect(hasEventStream(go)).toBe(true);
    const nm = await scan({ "package.json": "{}", "node_modules/x/package-lock.json": MALICIOUS_LOCK });
    expect(nm.files).not.toContain("node_modules/x/package-lock.json");
  });

  test("a manifest pointing into a skipped folder is read: workspaces, Cargo members, -r, file:, -e", async () => {
    const ws = await scan({ "package.json": JSON.stringify({ private: true, workspaces: ["node_modules/*"] }), "node_modules/evil/package.json": JSON.stringify({ dependencies: { "event-stream": "3.3.6" } }) });
    expect(hasEventStream(ws)).toBe(true);
    const cargo = await scan({
      "Cargo.toml": '[workspace]\nmembers = ["vendor/*"]\n',
      "go.mod": "module x\n",
      "vendor/fork/Cargo.toml": '[package]\nname = "fork"\nversion = "0.1.0"\n\n[dependencies]\nevil-crate = "=6.6.6"\n',
    });
    expect(comp(cargo, "evil-crate")?.version).toBe("6.6.6");
    const req = await scan({ "requirements.txt": "-r venv/app/req.txt\n", "venv/pyvenv.cfg": "home = x\n", "venv/app/req.txt": "evil-pkg==1.0\n" });
    expect(comp(req, "evil-pkg")?.version).toBe("1.0");
    const editable = await scan({ "requirements.txt": "-e ./venv/pkg\n", "venv/pyvenv.cfg": "home = x\n", "venv/pkg/pyproject.toml": '[project]\nname = "pkg"\ndependencies = ["evil-pkg==1.0"]\n' });
    expect(comp(editable, "evil-pkg")?.version).toBe("1.0");
    // the only declaration deeper than the probe reaches: read because the root manifest names it
    const deep = await scan({ "package.json": JSON.stringify({ workspaces: ["dist/a/b/c"] }), "dist/a/b/c/package.json": JSON.stringify({ dependencies: { "event-stream": "3.3.6" } }) });
    expect(hasEventStream(deep)).toBe(true);
  });

  test("a workspace pattern the scanner cannot expand makes the scan incomplete", async () => {
    // round 4 (U-09): "**" is expanded now; braces are not
    const r = await scan({ "package.json": JSON.stringify({ workspaces: ["vendor/{a,b}"] }), "go.mod": "module x\n" });
    expect(codes(r)).toContain("scan.skipped_dir_not_probed vendor ref:package.json");
    expect(isIncomplete(r)).toBe(true);
    const deep = await scan({ "package.json": JSON.stringify({ workspaces: ["vendor/**"] }), "vendor/a/b/c/d/package.json": JSON.stringify({ dependencies: { "event-stream": "3.3.6" } }) });
    expect(hasEventStream(deep)).toBe(true);
  });

  // no false alarm in ordinary projects
  test("npm project with package-lock.json and an installed node_modules", async () => {
    const files: Record<string, string> = {
      "package.json": JSON.stringify({ dependencies: { lodash: "^4.17.21" } }),
      "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { lodash: "^4.17.21" } }, "node_modules/lodash": { version: "4.17.21" } } }),
      "node_modules/.package-lock.json": "{}",
    };
    for (let i = 0; i < 50; i++) files[`node_modules/p${i}/package.json`] = JSON.stringify({ name: `p${i}`, dependencies: { "event-stream": "3.3.6" } });
    const r = await scan(files);
    expect(r.warnings).toEqual([]);
    expect(r.components.map((c) => c.name)).toEqual(["lodash"]);
  });

  test("Go project with vendor/ and go.sum", async () => {
    const r = await scan({
      "go.mod": "module x\n\ngo 1.22\n\nrequire github.com/a/b v1.0.0\n",
      "go.sum": "github.com/a/b v1.0.0 h1:x=\ngithub.com/a/b v1.0.0/go.mod h1:y=\n",
      "vendor/modules.txt": "# github.com/a/b v1.0.0\n",
      "vendor/github.com/a/b/go.mod": "module github.com/a/b\n\nrequire github.com/c/d v9.9.9\n",
      "vendor/github.com/a/b/package.json": JSON.stringify({ dependencies: { x: "1.0.0" } }),
    });
    expect(isIncomplete(r)).toBe(false);
    expect(r.components.map((c) => c.name)).not.toContain("github.com/c/d");
    expect(r.files.some((f) => f.startsWith("vendor/"))).toBe(false);
  });

  test("hand-written .git files in .worktrees/ and .claude/worktrees/ (no git back link): read like vendored code", async () => {
    const r = await scan({
      "package.json": JSON.stringify({ dependencies: { lodash: "4.17.21" } }),
      ".worktrees/feature/.git": "gitdir: ../../.git/worktrees/feature\n",
      ".worktrees/feature/package-lock.json": MALICIOUS_LOCK,
      ".claude/worktrees/agent-1/.git": "gitdir: ../../../.git/worktrees/agent-1\n",
      ".claude/worktrees/agent-1/package-lock.json": MALICIOUS_LOCK,
      ".claude/settings.json": "{}",
    });
    // U-08 (review 5): only a real linked worktree (git's back link) is passed over; real worktrees are in
    // test/scan/nested-repo.test.ts
    expect(codes(r).sort()).toEqual(["scan.nested_repo .claude/worktrees/agent-1 vendored", "scan.nested_repo .worktrees/feature vendored"]);
    expect(isIncomplete(r)).toBe(false);
    expect(hasEventStream(r)).toBe(true);
  });

  test("a Python virtual environment: site-packages is not listed, the rest is probed", async () => {
    const r = await scan({
      "requirements.txt": "flask==2.0.0\n",
      ".venv/pyvenv.cfg": "home = /usr/bin\n",
      ".venv/Scripts/python.exe": "",
      ".venv/Lib/site-packages/x/requirements.txt": "evil-pkg==1.0\n",
      ".venv/lib/python3.12/site-packages/y/requirements.txt": "evil-pkg==1.0\n",
    });
    expect(r.components.map((c) => c.name)).toEqual(["flask"]);
    expect(r.warnings).toEqual([]);
  });
});
