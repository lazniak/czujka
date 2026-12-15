// What review round 4 left open in the scanner (TASKS.md "Po czwartym przeglądzie"): U-13 manifests a lockfile covered
// without comparing names, U-19 content behind links, U-20 registry notes in more files. Real files in a temporary
// folder through scanPath; nothing touches the network.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { ScanResult } from "../../src/core/types.ts";
import { isIncomplete, scanPath } from "../../src/scan/index.ts";

let base: string;
beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), "czujka-r4left-"));
});
afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});

let n = 0;
function tree(files: Record<string, string>, dirs: string[] = [], at?: string): string {
  const root = at ?? join(base, `t${n++}`);
  mkdirSync(root, { recursive: true });
  for (const d of dirs) mkdirSync(join(root, d), { recursive: true });
  for (const [rel, content] of Object.entries(files)) {
    const p = join(root, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
  }
  return root;
}

const scan = (files: Record<string, string>, dirs: string[] = []) => scanPath(tree(files, dirs));
const codes = (r: ScanResult) => r.warnings.map((w) => `${w.code}${w.file ? " " + w.file : ""}${w.detail ? " " + w.detail : ""}`);
const registryNotes = (r: ScanResult) => codes(r).filter((c) => c.startsWith("manifest.custom_registry"));

describe("U-20: more files give the custom registry note", () => {
  test("package-lock.json: resolved outside registry.npmjs.org (v3 and v1), local and registry ones give nothing", async () => {
    const v3 = JSON.stringify({
      name: "x",
      lockfileVersion: 3,
      packages: {
        "": { name: "x", dependencies: { a: "1.0.0", b: "1.0.0", c: "1.0.0", d: "file:../d" } },
        "node_modules/a": { version: "1.0.0", resolved: "https://registry.npmjs.org/a/-/a-1.0.0.tgz" },
        "node_modules/b": { version: "1.0.0", resolved: "https://user:secret@npm.corp.example/b/-/b-1.0.0.tgz" },
        "node_modules/c": { version: "1.0.0", resolved: "https://npm.corp.example/c/-/c-1.0.0.tgz" },
        "node_modules/d": { resolved: "../d", link: true },
      },
    });
    const r = await scan({ "package-lock.json": v3, "package.json": JSON.stringify({ dependencies: { a: "1.0.0", b: "1.0.0", c: "1.0.0" } }) });
    expect(registryNotes(r)).toEqual(["manifest.custom_registry package-lock.json resolved:npm.corp.example"]);
    expect(JSON.stringify(r.warnings)).not.toContain("secret");
    expect(isIncomplete(r)).toBe(false);
    const v1 = JSON.stringify({ name: "x", lockfileVersion: 1, dependencies: { a: { version: "1.0.0", resolved: "https://mirror.example/a.tgz" } } });
    const r1 = await scan({ "package-lock.json": v1 });
    expect(registryNotes(r1)).toEqual(["manifest.custom_registry package-lock.json resolved:mirror.example"]);
  });

  test("pnpm-lock.yaml: a tarball outside the npm registry", async () => {
    const lock = [
      "lockfileVersion: '9.0'",
      "importers:",
      "  .:",
      "    dependencies:",
      "      a:",
      "        specifier: 1.0.0",
      "        version: 1.0.0",
      "packages:",
      "  a@1.0.0:",
      "    resolution: {integrity: sha512-x, tarball: https://npm.corp.example/a/-/a-1.0.0.tgz}",
      "  b@1.0.0:",
      "    resolution: {integrity: sha512-y}",
      "snapshots:",
      "  a@1.0.0: {}",
      "  b@1.0.0: {}",
      "",
    ].join("\n");
    const r = await scan({ "pnpm-lock.yaml": lock });
    expect(registryNotes(r)).toEqual(["manifest.custom_registry pnpm-lock.yaml tarball:npm.corp.example"]);
  });

  test("[[tool.poetry.source]] outside PyPI", async () => {
    const r = await scan({
      "pyproject.toml": '[tool.poetry]\nname = "x"\n\n[tool.poetry.dependencies]\npython = "^3.11"\nrequests = "2.31.0"\n\n[[tool.poetry.source]]\nname = "corp"\nurl = "https://pypi.corp.example/simple/"\npriority = "primary"\n\n[[tool.poetry.source]]\nname = "pypi"\nurl = "https://pypi.org/simple/"\n',
    });
    expect(registryNotes(r)).toEqual(["manifest.custom_registry pyproject.toml source:pypi.corp.example"]);
  });

  test("Gradle: maven { url } and maven(url) in build and settings files; public repositories and publishing give nothing", async () => {
    const groovy = [
      "repositories {",
      "  mavenCentral()",
      "  google()",
      "  maven { url 'https://jitpack.io' }",
      "  maven { url = uri(\"https://repo.corp.example/maven2\") }",
      "  maven { url 'https://repo1.maven.org/maven2' }",
      "}",
      "publishing {",
      "  repositories { maven { url 'https://publish.corp.example/releases' } }",
      "}",
      "dependencies { implementation 'com.google.guava:guava:32.0.0-jre' }",
      "",
    ].join("\n");
    const kts = 'dependencyResolutionManagement {\n  repositories {\n    mavenCentral()\n    maven("https://kts.corp.example/m2")\n    ivy { setUrl("https://ivy.corp.example") }\n  }\n}\ninclude(":app")\n';
    const r = await scan({ "build.gradle": groovy, "settings.gradle.kts": kts, "app/build.gradle.kts": "plugins { java }\n" });
    expect(registryNotes(r).sort()).toEqual([
      "manifest.custom_registry build.gradle repository:jitpack.io",
      "manifest.custom_registry build.gradle repository:repo.corp.example",
      "manifest.custom_registry settings.gradle.kts ivy:ivy.corp.example",
      "manifest.custom_registry settings.gradle.kts repository:kts.corp.example",
    ]);
  });

  test("Composer: composer and vcs repositories outside packagist.org", async () => {
    const r = await scan({
      "composer.json": JSON.stringify({
        require: { "acme/lib": "1.0.0" },
        repositories: [
          { type: "composer", url: "https://satis.corp.example" },
          { type: "vcs", url: "https://git.corp.example/acme/lib.git" },
          { type: "composer", url: "https://repo.packagist.org" },
          { type: "path", url: "packages/*" },
        ],
      }),
      "composer.lock": JSON.stringify({ packages: [{ name: "acme/lib", version: "1.0.0" }], "packages-dev": [] }),
    });
    expect(registryNotes(r).sort()).toEqual(["manifest.custom_registry composer.json composer:satis.corp.example", "manifest.custom_registry composer.json vcs:git.corp.example"]);
  });
});

/** A junction (Windows) or directory symlink; false when the system does not allow one here. */
function link(target: string, path: string): boolean {
  try {
    mkdirSync(dirname(path), { recursive: true });
    symlinkSync(target, path, "junction");
    return true;
  } catch {
    return false;
  }
}
const names = (r: ScanResult) => r.components.map((c) => c.name).sort();

describe("U-19: links inside the root are followed once, links out of it make the scan incomplete", () => {
  test("a junction to a folder inside the root is followed and the folder read once, at its real path", async () => {
    const root = tree({ "requirements.txt": "inside==1.0\n", "lib/shared/requirements.txt": "shared-pkg==2.0\n" });
    if (!link(join(root, "lib", "shared"), join(root, "app", "shared"))) return;
    const r = await scanPath(root);
    expect(names(r)).toEqual(["inside", "shared-pkg"]);
    expect(codes(r)).toContain("scan.link_followed app/shared lib/shared");
    // the folder is read once, at its real path
    expect(r.files.filter((f) => f.endsWith("shared/requirements.txt"))).toEqual(["lib/shared/requirements.txt"]);
    expect(isIncomplete(r)).toBe(false);
  });

  test("a junction into a skipped folder is not followed (the probe of that folder decides), informational", async () => {
    const root = tree({ "requirements.txt": "inside==1.0\n", "build/gen/requirements.txt": "gen-pkg==1.0\n" });
    if (!link(join(root, "build", "gen"), join(root, "gen"))) return;
    const r = await scanPath(root);
    // build/ is a skipped folder: not followed through the link either (probe rules decide what is read there)
    expect(codes(r)).toContain("scan.reparse_point gen skipped");
    expect(isIncomplete(r)).toBe(false);
  });

  test("a link cycle ends: a junction to the root or to a parent is walked once", async () => {
    const root = tree({ "requirements.txt": "inside==1.0\n", "a/b/requirements.txt": "deep==1.0\n" });
    if (!link(root, join(root, "a", "loop"))) return;
    if (!link(join(root, "a"), join(root, "a", "b", "up"))) return;
    const r = await scanPath(root);
    expect(names(r)).toEqual(["deep", "inside"]);
    expect(codes(r)).toContain("scan.reparse_point a/loop cycle");
    expect(codes(r)).toContain("scan.link_followed a/b/up a");
    expect(r.files.filter((f) => f.endsWith("requirements.txt"))).toEqual(["a/b/requirements.txt", "requirements.txt"]);
    expect(isIncomplete(r)).toBe(false);
  });

  test("a junction out of the root: scan.link_outside, incomplete, the target is not read", async () => {
    const outside = tree({ "package-lock.json": "{}", "requirements.txt": "outside-pkg==1.0\n" });
    const root = tree({ "requirements.txt": "inside==1.0\n" });
    if (!link(outside, join(root, "vendored", "lib"))) return;
    const r = await scanPath(root);
    expect(names(r)).toEqual(["inside"]);
    expect(codes(r)).toContain("scan.link_outside vendored/lib outside");
    expect(isIncomplete(r)).toBe(true);
  });

  test("a dangling junction is informational", async () => {
    const gone = tree({ "x.txt": "x" });
    const root = tree({ "requirements.txt": "inside==1.0\n" });
    if (!link(gone, join(root, "old"))) return;
    rmSync(gone, { recursive: true, force: true });
    const r = await scanPath(root);
    expect(codes(r)).toContain("scan.reparse_point old missing");
    expect(isIncomplete(r)).toBe(false);
  });

  test("a junction named like a skipped folder (node_modules, .venv) stays informational", async () => {
    const outside = tree({ "requirements.txt": "x==1\n" });
    const root = tree({ "requirements.txt": "inside==1.0\n" });
    if (!link(outside, join(root, ".venv"))) return;
    const r = await scanPath(root);
    expect(codes(r)).toContain("scan.reparse_point .venv");
    expect(isIncomplete(r)).toBe(false);
  });

  test("past MAX_FOLLOWED_LINKS a link is not followed and the scan is incomplete", async () => {
    const { MAX_FOLLOWED_LINKS } = await import("../../src/scan/walk.ts");
    const files: Record<string, string> = { "requirements.txt": "inside==1.0\n" };
    for (let i = 0; i <= MAX_FOLLOWED_LINKS; i++) files[`real/d${String(i).padStart(3, "0")}/requirements.txt`] = `p${i}==1.0\n`;
    const root = tree(files);
    for (let i = 0; i <= MAX_FOLLOWED_LINKS; i++) if (!link(join(root, "real", `d${String(i).padStart(3, "0")}`), join(root, "links", `l${String(i).padStart(3, "0")}`))) return;
    const r = await scanPath(root);
    expect(codes(r).filter((c) => c.startsWith("scan.link_not_followed"))).toEqual([`scan.link_not_followed links/l${String(MAX_FOLLOWED_LINKS).padStart(3, "0")} limit:${MAX_FOLLOWED_LINKS}`]);
    expect(isIncomplete(r)).toBe(true);
  });
});

const GEMFILE_LOCK =(...gems: string[]) => `GEM\n  remote: https://rubygems.org/\n  specs:\n${gems.map((g) => `    ${g} (1.0.0)\n`).join("")}\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n${gems.map((g) => `  ${g}\n`).join("")}`;
const MIX_LOCK = (...names: string[]) => `%{\n${names.map((n) => `  "${n}": {:hex, :${n}, "1.0.0", "x", [:mix], [], "hexpm", "y"},\n`).join("")}}\n`;
const unsupported = (r: ScanResult) => codes(r).filter((c) => c.startsWith("manifest.unsupported"));

describe("U-13: a manifest the text reader cannot follow is not covered by a lockfile", () => {
  test("Gemfile: eval_gemfile is read when it is a literal path in the project, opaque otherwise", async () => {
    const lock = GEMFILE_LOCK("rack", "evilgem");
    const ok = await scan({ Gemfile: 'source "https://rubygems.org"\ngem "rack"\neval_gemfile "Gemfile.local"\n', "Gemfile.local": 'gem "evilgem"\n', "Gemfile.lock": lock });
    expect(unsupported(ok)).toEqual([]);
    // the included file names a gem the lockfile lacks: not covered
    const missing = await scan({ Gemfile: 'gem "rack"\neval_gemfile("Gemfile.local")\n', "Gemfile.local": 'gem "other"\n', "Gemfile.lock": lock });
    expect(unsupported(missing)).toEqual(["manifest.unsupported Gemfile gemfile"]);
    // a path in a variable, or a file that is not there: opaque
    const variable = await scan({ Gemfile: 'gem "rack"\neval_gemfile File.join(__dir__, "extra.rb")\n', "Gemfile.lock": lock });
    expect(unsupported(variable)).toEqual(["manifest.unsupported Gemfile opaque:1"]);
    expect(isIncomplete(variable)).toBe(true);
    const absent = await scan({ Gemfile: 'gem "rack"\neval_gemfile "missing.rb"\n', "Gemfile.lock": lock });
    expect(unsupported(absent)).toEqual(["manifest.unsupported Gemfile opaque:1"]);
  });

  test("Gemfile: a gem name in a variable, a loop or interpolation is opaque", async () => {
    const lock = GEMFILE_LOCK("rack", "a", "b");
    for (const gemfile of ['gem "rack"\n%w[a b].each { |g| gem g }\n', 'gem "rack"\n["a", "b"].each do |name|\n  gem name\nend\n', 'gem "rack"\nv = "a"\ngem "#{v}"\n', 'gem "rack"\ngems = ["a"]\ngem(*gems)\n']) {
      const r = await scan({ Gemfile: gemfile, "Gemfile.lock": lock });
      expect(unsupported(r)).toEqual(["manifest.unsupported Gemfile opaque:1"]);
    }
    // literal names, groups and platforms stay as they were: covered
    const plain = await scan({ Gemfile: 'source "https://rubygems.org"\ngem "rack", "~> 2.0"\ngroup :test do\n  gem "a"\nend\ngem("b", require: false)\n', "Gemfile.lock": lock });
    expect(unsupported(plain)).toEqual([]);
  });

  test("Gemfile: gemspec is followed to its add_dependency names", async () => {
    const spec = (deps: string) => `Gem::Specification.new do |spec|\n  spec.name = "mylib"\n  spec.version = "1.0.0"\n${deps}end\n`;
    const lock = GEMFILE_LOCK("rails", "rspec");
    const ok = await scan({ Gemfile: 'source "https://rubygems.org"\ngemspec\n', "mylib.gemspec": spec('  spec.add_dependency "rails", ">= 7"\n  spec.add_development_dependency("rspec")\n'), "Gemfile.lock": lock });
    expect(unsupported(ok)).toEqual([]);
    const missing = await scan({ Gemfile: "gemspec\n", "mylib.gemspec": spec('  spec.add_runtime_dependency "evilgem"\n'), "Gemfile.lock": lock });
    expect(unsupported(missing)).toEqual(["manifest.unsupported Gemfile gemfile"]);
    const loop = await scan({ Gemfile: "gemspec\n", "mylib.gemspec": spec("  %w[rails rspec].each { |d| spec.add_dependency d }\n"), "Gemfile.lock": lock });
    expect(unsupported(loop)).toEqual(["manifest.unsupported Gemfile opaque:1"]);
    // no gemspec, or two without name:, is opaque; path: and name: pick one
    expect(unsupported(await scan({ Gemfile: "gemspec\n", "Gemfile.lock": lock }))).toEqual(["manifest.unsupported Gemfile opaque:1"]);
    expect(unsupported(await scan({ Gemfile: "gemspec\n", "a.gemspec": spec(""), "b.gemspec": spec(""), "Gemfile.lock": lock }))).toEqual(["manifest.unsupported Gemfile opaque:1"]);
    const picked = await scan({ Gemfile: 'gemspec path: "lib", name: "b"\n', "lib/a.gemspec": spec('  spec.add_dependency "evilgem"\n'), "lib/b.gemspec": spec('  spec.add_dependency "rails"\n'), "Gemfile.lock": lock });
    expect(unsupported(picked)).toEqual([]);
  });

  test("mix.exs: {:name, @version} is compared, a list built in code is opaque", async () => {
    const mix = (deps: string) => `defmodule X.MixProject do\n  use Mix.Project\n  @phoenix_version "1.7.0"\n  def project, do: [app: :x, deps: deps()]\n  defp deps do\n    ${deps}\n  end\nend\n`;
    const ok = await scan({ "mix.exs": mix('[\n      {:phoenix, @phoenix_version},\n      {:plug, "~> 1.14", only: :test},\n      {:local, path: "../local"},\n      {:sibling, in_umbrella: true}\n    ]'), "mix.lock": MIX_LOCK("phoenix", "plug") });
    expect(unsupported(ok)).toEqual([]);
    // before U-13 a name next to @version was not seen, so any lockfile covered it
    const missing = await scan({ "mix.exs": mix('[{:plug, "~> 1.14"}, {:evil, @phoenix_version}]'), "mix.lock": MIX_LOCK("plug") });
    expect(unsupported(missing)).toEqual(["manifest.unsupported mix.exs mix.exs"]);
    const built = await scan({ "mix.exs": mix('[{:plug, "~> 1.14"}] ++ extra_deps()'), "mix.lock": MIX_LOCK("plug") });
    expect(unsupported(built)).toEqual(["manifest.unsupported mix.exs opaque:1"]);
    const variable = await scan({ "mix.exs": mix('[{:plug, "~> 1.14"}, dep_from_env]'), "mix.lock": MIX_LOCK("plug") });
    expect(unsupported(variable)).toEqual(["manifest.unsupported mix.exs opaque:1"]);
  });

  test("pubspec.yaml: dependency_overrides must be in pubspec.lock", async () => {
    const lock = 'packages:\n  http:\n    dependency: "direct main"\n    source: hosted\n    version: "1.0.0"\n';
    const r = await scan({ "pubspec.yaml": "name: x\ndependencies:\n  http: ^1.0.0\ndependency_overrides:\n  evil_pub: 0.1.0\n", "pubspec.lock": lock });
    expect(unsupported(r)).toEqual(["manifest.unsupported pubspec.yaml pubspec.yaml"]);
    const ok = await scan({ "pubspec.yaml": "name: x\ndependencies:\n  http: ^1.0.0\ndependency_overrides:\n  http: 1.0.0\n", "pubspec.lock": lock });
    expect(unsupported(ok)).toEqual([]);
  });

  test("Package.swift: a URL in a variable or built by interpolation is opaque", async () => {
    const resolved = JSON.stringify({ pins: [{ identity: "swift-nio", kind: "remoteSourceControl", location: "https://github.com/apple/swift-nio.git", state: { revision: "a", version: "2.62.0" } }], version: 2 });
    const pkg = (deps: string) => `// swift-tools-version:5.9\nimport PackageDescription\nlet base = "https://github.com/apple"\nlet package = Package(name: "x", dependencies: [${deps}])\n`;
    expect(unsupported(await scan({ "Package.swift": pkg('.package(url: "https://github.com/apple/swift-nio.git", from: "2.0.0"), .package(path: "../Local")'), "Package.resolved": resolved }))).toEqual([]);
    for (const deps of ['.package(url: base + "/evil.git", from: "1.0.0")', '.package(url: "\\(base)/evil.git", from: "1.0.0")', '.package(url: evilURL, from: "1.0.0")']) {
      const r = await scan({ "Package.swift": pkg(`.package(url: "https://github.com/apple/swift-nio.git", from: "2.0.0"), ${deps}`), "Package.resolved": resolved });
      expect(unsupported(r)).toEqual(["manifest.unsupported Package.swift opaque:1"]);
    }
  });

  test("a local folder outside the root is covered only by a lockfile that names it", async () => {
    const pj = JSON.stringify({ dependencies: { shared: "file:../shared", "left-pad": "1.3.0" } });
    const lock = (extra: Record<string, unknown>) => JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { "left-pad": "1.3.0" } }, "node_modules/left-pad": { version: "1.3.0" }, ...extra } });
    // a lockfile with packages that does not mention ../shared (stale, or planted): the folder stays unseen
    const stale = await scan({ "package.json": pj, "package-lock.json": lock({}) });
    expect(codes(stale)).toContain("manifest.partial package.json outside:1");
    // one that names it (npm writes the folder and a link to it)
    const named = await scan({ "package.json": pj, "package-lock.json": lock({ "../shared": { name: "shared", version: "1.0.0" }, "node_modules/shared": { resolved: "../shared", link: true } }) });
    expect(codes(named).filter((c) => c.includes("outside"))).toEqual([]);
    // a longer path that merely contains the name does not count
    const other = await scan({ "package.json": pj, "package-lock.json": lock({ "../shared-other": { name: "x", version: "1.0.0" }, "../../shared": { name: "y", version: "1.0.0" } }) });
    expect(codes(other)).toContain("manifest.partial package.json outside:1");
  });

  test("Cargo: a path crate outside the root is covered when Cargo.lock lists its name", async () => {
    const toml = '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1.0"\nhelper = { path = "../helper" }\n';
    const lock = (extra: string) => `version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n${extra}`;
    expect(codes(await scan({ "Cargo.toml": toml, "Cargo.lock": lock("") }))).toContain("manifest.partial Cargo.toml outside:1");
    expect(codes(await scan({ "Cargo.toml": toml, "Cargo.lock": lock('\n[[package]]\nname = "helper"\nversion = "0.1.0"\n') })).filter((c) => c.includes("outside"))).toEqual([]);
  });

  test("Poetry writes the folder relative to the lockfile", async () => {
    const pyproject = '[tool.poetry]\nname = "x"\n\n[tool.poetry.dependencies]\npython = "^3.11"\nrequests = "2.31.0"\nlib = { path = "../lib", develop = true }\n';
    const poetry = (extra: string) => `[[package]]\nname = "requests"\nversion = "2.31.0"\n${extra}`;
    expect(codes(await scan({ "pyproject.toml": pyproject, "poetry.lock": poetry("") }))).toContain("manifest.partial pyproject.toml outside:1");
    const named = await scan({ "pyproject.toml": pyproject, "poetry.lock": poetry('\n[[package]]\nname = "lib"\nversion = "0.1.0"\ndevelop = true\n\n[package.source]\ntype = "directory"\nurl = "../lib"\n') });
    expect(codes(named).filter((c) => c.includes("outside"))).toEqual([]);
  });
});

describe("round 6: setup.py that cannot add a package gives no warning (false alarms on real repositories)", () => {
  const warns = async (setupPy: string) => codes(await scan({ "setup.py": setupPy, "requirements.txt": "flask==2.0.0\n" })).includes("manifest.unsupported setup.py setup.py");

  test("a helper script named setup.py (no setuptools) that installs only from a requirements file", async () => {
    expect(await warns('import subprocess, sys\n\ndef install():\n    print("skipping pip install")\n    subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])\n\nif __name__ == "__main__":\n    install()\n')).toBe(false);
    expect(await warns('import os\nfrom pathlib import Path\n\ndef setup():\n    Path("static").mkdir(exist_ok=True)\n\nsetup()\n')).toBe(false);
  });

  test("a C or CUDA extension build without any dependency keyword", async () => {
    expect(await warns('from setuptools import setup\nfrom torch.utils.cpp_extension import CUDAExtension, BuildExtension\nsetup(name="simple_knn", ext_modules=[CUDAExtension(name="simple_knn._C", sources=["ext.cpp"])], cmdclass={"build_ext": BuildExtension})\n')).toBe(false);
    expect(await warns("from distutils.core import setup\nsetup(name='spatialmedia', version='2.0', packages=['spatialmedia'])\n")).toBe(false);
    // a compiler method is not the compile() builtin
    expect(await warns("from setuptools import setup\nclass B:\n    def run(self):\n        objs = self.compiler.compile(['x.c'])\nsetup(name='brotli', cmdclass={'build_ext': B})\n")).toBe(false);
  });

  test("still warns: a pip install of a named package, ** unpacking, exec, or any dependency keyword", async () => {
    expect(await warns('import os\nos.system("pip install evil-pkg")\n')).toBe(true);
    expect(await warns('import subprocess, sys\nsubprocess.check_call([sys.executable, "-m", "pip", "install", "evil-pkg"])\n')).toBe(true);
    expect(await warns('from setuptools import setup\nimport json\nsetup(**json.load(open("meta.json")))\n')).toBe(true);
    expect(await warns('from setuptools import setup\nexec(open("deps.py").read())\nsetup(name="x")\n')).toBe(true);
    expect(await warns('from setuptools import setup\nsetup(name="x", setup_requires=["cython"])\n')).toBe(true);
    expect(await warns('setup(install_requires=["evil-pkg"])\n')).toBe(true);
  });
});
