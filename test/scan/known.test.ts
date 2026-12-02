// Every known dependency-list name gives components or a warning that marks the scan incomplete (security review 2,
// N-02 c). Names are written in mixed letter case on purpose (N-02 a).
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { DEPENDENCY_FILE_TABLE, INCOMPLETE_WARNING_CODES, isIncomplete, KNOWN_DEPENDENCY_FILES, scanPath } from "../../src/scan/index.ts";

let base: string;
beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), "czujka-known-"));
});
afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});

let n = 0;
function tree(files: Record<string, string | Uint8Array>): string {
  const root = join(base, `t${n++}`);
  mkdirSync(root, { recursive: true });
  for (const [rel, content] of Object.entries(files)) {
    const p = join(root, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
  }
  return root;
}

/** "package-lock.json" -> "PaCkAgE-LoCk.jSoN": the scanner must not care. */
const mixedCase = (s: string) => [...s].map((c, i) => (i % 2 ? c.toLowerCase() : c.toUpperCase())).join("");

const NPM_LOCK = JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { "event-stream": "3.3.6" } }, "node_modules/event-stream": { version: "3.3.6" } } });

/** One realistic sample with one dependency per known name. */
const SAMPLES: Record<string, string | Uint8Array> = {
  "package-lock.json": NPM_LOCK,
  "npm-shrinkwrap.json": NPM_LOCK,
  "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      event-stream:\n        specifier: 3.3.6\n        version: 3.3.6\npackages:\n  event-stream@3.3.6:\n    resolution: {integrity: sha512-x}\nsnapshots:\n  event-stream@3.3.6: {}\n",
  "yarn.lock": '# yarn lockfile v1\n\n"event-stream@3.3.6":\n  version "3.3.6"\n  resolved "https://registry.yarnpkg.com/event-stream/-/event-stream-3.3.6.tgz"\n',
  "bun.lock": '{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"event-stream": "3.3.6"}}}, "packages": {"event-stream": ["event-stream@3.3.6", "", {}, "sha512-x"]}}',
  "deno.lock": JSON.stringify({ version: "4", specifiers: { "npm:event-stream@3.3.6": "3.3.6" }, npm: { "event-stream@3.3.6": { integrity: "x" } } }),
  "package.json": '{"dependencies": {"event-stream": "3.3.6"}}',
  "bun.lockb": new Uint8Array([0x23, 0x21, 0x2f, 0x75, 0x73, 0x72, 0x00, 0x01, 0x02, 0xff]),
  "poetry.lock": '[[package]]\nname = "flask"\nversion = "2.0.0"\n',
  "uv.lock": 'version = 1\n\n[[package]]\nname = "flask"\nversion = "2.0.0"\nsource = { registry = "https://pypi.org/simple" }\n',
  "pipfile.lock": '{"_meta": {}, "default": {"flask": {"version": "==2.0.0"}}, "develop": {}}',
  "pdm.lock": '[[package]]\nname = "flask"\nversion = "2.0.0"\n',
  "requirements.txt": "flask==2.0.0\n",
  "pyproject.toml": '[project]\nname = "x"\ndependencies = ["flask==2.0.0"]\n',
  pipfile: '[packages]\nflask = "==2.0.0"\n',
  "setup.py": "from setuptools import setup\nsetup(install_requires=['flask'])\n",
  "setup.cfg": "[options]\ninstall_requires =\n    flask\n",
  "cargo.lock": '[[package]]\nname = "evil"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
  "cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n\n[dependencies]\nserde = "=1.0.0"\n',
  "go.mod": "module x\n\ngo 1.22\n\nrequire github.com/a/b v1.0.0\n",
  "go.sum": "github.com/a/b v1.0.0 h1:x=\ngithub.com/a/b v1.0.0/go.mod h1:y=\n",
  "pom.xml": "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version></dependency></dependencies></project>",
  "build.gradle": 'dependencies {\n  implementation "g:a:1.0"\n}\n',
  "build.gradle.kts": 'dependencies {\n  implementation("g:a:1.0")\n}\n',
  "gradle.lockfile": "g:a:1.0=compileClasspath\nempty=\n",
  "libs.versions.toml": '[libraries]\na = "g:a:1.0"\n',
  "packages.lock.json": '{"version": 1, "dependencies": {"net8.0": {"Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.1"}}}}',
  "app.csproj": '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.1" /></ItemGroup></Project>',
  "packages.config": '<packages><package id="Newtonsoft.Json" version="13.0.1" /></packages>',
  "directory.packages.props": '<Project><ItemGroup><GlobalPackageReference Include="Nerdbank.GitVersioning" Version="3.6.133" /></ItemGroup></Project>',
  "composer.lock": '{"packages": [{"name": "a/b", "version": "1.0.0"}], "packages-dev": []}',
  "composer.json": '{"require": {"a/b": "1.0.0"}}',
  "gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.0)\n\nDEPENDENCIES\n  rack\n",
  "gems.locked": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.0)\n\nDEPENDENCIES\n  rack\n",
  gemfile: "source 'https://rubygems.org'\ngem 'rack'\n",
  "gems.rb": "source 'https://rubygems.org'\ngem 'rack'\n",
  "mix.lock": '%{\n  "plug": {:hex, :plug, "1.14.0", "x", [:mix], [], "hexpm", "y"},\n}\n',
  "mix.exs": "defmodule X.MixProject do\n  defp deps, do: [{:plug, \"~> 1.14\"}]\nend\n",
  "pubspec.lock": 'packages:\n  http:\n    dependency: "direct main"\n    source: hosted\n    version: "1.0.0"\n',
  "pubspec.yaml": "name: x\ndependencies:\n  http: ^1.0.0\n",
  "package.resolved": JSON.stringify({ pins: [{ identity: "swift-nio", kind: "remoteSourceControl", location: "https://github.com/apple/swift-nio.git", state: { revision: "a", version: "2.62.0" } }], version: 2 }),
  "package.swift": '// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: "x", dependencies: [.package(url: "https://github.com/apple/swift-nio.git", from: "2.0.0")])\n',
  "podfile.lock": "PODS:\n  - Alamofire (5.6.4)\n\nDEPENDENCIES:\n  - Alamofire\n",
  podfile: "platform :ios, '15.0'\npod 'Alamofire'\n",
  "conanfile.txt": "[requires]\nzlib/1.2.13\n",
  "conanfile.py": "from conan import ConanFile\nclass X(ConanFile):\n    requires = 'zlib/1.2.13'\n",
  "conan.lock": '{"version": "0.5", "requires": ["zlib/1.2.13"]}',
  "vcpkg.json": '{"name": "x", "dependencies": ["zlib"]}',
};

describe("known dependency lists (N-02 c)", () => {
  test("the table is lower case, unique, and every unread row has a code from INCOMPLETE_WARNING_CODES", () => {
    expect(new Set(KNOWN_DEPENDENCY_FILES).size).toBe(KNOWN_DEPENDENCY_FILES.length);
    for (const row of DEPENDENCY_FILE_TABLE) {
      expect(row.name).toBe(row.name.toLowerCase());
      if (row.support !== "parsed") expect(INCOMPLETE_WARNING_CODES.has(row.code!)).toBe(true);
    }
    expect(Object.keys(SAMPLES).sort()).toEqual([...KNOWN_DEPENDENCY_FILES].sort());
  });

  for (const row of DEPENDENCY_FILE_TABLE) {
    const fileName = mixedCase(row.name);
    test(`${fileName}: components or an incomplete scan, never silence`, async () => {
      const r = await scanPath(tree({ [fileName]: SAMPLES[row.name]! }));
      const packages = r.components.filter((c) => c.kind === "package");
      if (row.support === "parsed") {
        expect(packages.length).toBeGreaterThan(0);
        expect(r.files).toContain(fileName);
      } else {
        expect(isIncomplete(r)).toBe(true);
        expect(r.warnings).toContainEqual({ code: row.code!, file: fileName, detail: row.name });
      }
    });
  }

  test("conditional names are covered by a readable list next to them", async () => {
    const quiet = async (files: Record<string, string | Uint8Array>) => {
      const r = await scanPath(tree(files));
      return r.warnings.filter((w) => w.code === "manifest.unsupported" || w.code === "lockfile.unsupported");
    };
    // round 3 (T-03): a requirements file covers setup.py only when setup.py names it
    expect(await quiet({ "setup.py": SAMPLES["setup.py"]!, "requirements-dev.txt": "flask==2.0.0\n" })).toHaveLength(1);
    // round 4 (U-04): a lockfile covers only together with its own manifest (uv.lock with pyproject.toml)
    expect(await quiet({ "Setup.cfg": SAMPLES["setup.cfg"]!, "uv.lock": SAMPLES["uv.lock"]! })).toHaveLength(1);
    expect(await quiet({ "Setup.cfg": SAMPLES["setup.cfg"]!, "uv.lock": SAMPLES["uv.lock"]!, "pyproject.toml": '[project]\nname = "x"\ndynamic = ["dependencies"]\n' })).toEqual([]);
    expect(await quiet({ "setup.py": SAMPLES["setup.py"]!, "pyproject.toml": SAMPLES["pyproject.toml"]! })).toEqual([]);
    // a pyproject.toml that lists nothing does not cover setup.py
    expect(await quiet({ "setup.py": SAMPLES["setup.py"]!, "pyproject.toml": '[build-system]\nrequires = ["setuptools"]\n' })).toHaveLength(1);
    // a covering file in another folder does not count
    expect(await quiet({ "setup.py": SAMPLES["setup.py"]!, "sub/requirements.txt": "flask==2.0.0\n" })).toHaveLength(1);
    expect(await quiet({ Gemfile: SAMPLES.gemfile!, "Gemfile.lock": SAMPLES["gemfile.lock"]! })).toEqual([]);
    expect(await quiet({ "mix.exs": SAMPLES["mix.exs"]!, "mix.lock": SAMPLES["mix.lock"]! })).toEqual([]);
    expect(await quiet({ "Package.swift": SAMPLES["package.swift"]!, "Package.resolved": SAMPLES["package.resolved"]! })).toEqual([]);
    expect(await quiet({ Podfile: SAMPLES.podfile!, "Podfile.lock": SAMPLES["podfile.lock"]! })).toEqual([]);
    // a covering file that could not be read covers nothing
    expect(await quiet({ "setup.py": SAMPLES["setup.py"]!, "Pipfile.lock": "{ broken" })).toHaveLength(1);
  });

  test("bun.lockb: covered by a text bun.lock that is at least as new, reported when bun.lock is older", async () => {
    const newer = tree({ "bun.lockb": SAMPLES["bun.lockb"]!, "bun.lock": SAMPLES["bun.lock"]! });
    const t = Date.now() / 1000;
    utimesSync(join(newer, "bun.lockb"), t - 100, t - 100);
    utimesSync(join(newer, "bun.lock"), t, t);
    const a = await scanPath(newer);
    expect(a.warnings.some((w) => w.code === "lockfile.unsupported")).toBe(false);
    expect(a.components.some((c) => c.name === "event-stream")).toBe(true);
    const older = tree({ "bun.lockb": SAMPLES["bun.lockb"]!, "bun.lock": SAMPLES["bun.lock"]! });
    utimesSync(join(older, "bun.lock"), t - 100, t - 100);
    utimesSync(join(older, "bun.lockb"), t, t);
    const b = await scanPath(older);
    expect(b.warnings).toContainEqual({ code: "lockfile.unsupported", file: "bun.lockb", detail: "bun.lockb" });
    expect(isIncomplete(b)).toBe(true);
  });
});
