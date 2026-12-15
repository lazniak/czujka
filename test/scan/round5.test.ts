// Scanner limits left after review round 4 (TASKS.md): U-20 registries outside the public ones, U-29 broken or empty
// dependency files, go.work / settings.gradle / Composer path / Package.resolved registry pins, lockfiles straight in
// node_modules and deeper in skipped folders, and other version-control systems inside a git project. Real files in a
// temporary folder through scanPath; nothing touches the network.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { ScanResult } from "../../src/core/types.ts";
import { INCOMPLETE_WARNING_CODES, isIncomplete, scanPath } from "../../src/scan/index.ts";
import { gradleStructureProblem } from "../../src/scan/parsers/java.ts";
import { registryHost } from "../../src/scan/registries.ts";

let base: string;
beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), "czujka-round5-"));
});
afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});

let n = 0;
function tree(files: Record<string, string>, dirs: string[] = []): string {
  const root = join(base, `t${n++}`);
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
const has = (r: ScanResult, name: string) => r.components.some((c) => c.name === name);
const EVIL_LOCK = JSON.stringify({ name: "x", lockfileVersion: 3, packages: { "": { name: "x", dependencies: { "event-stream": "3.3.6" } }, "node_modules/event-stream": { version: "3.3.6" } } });
const GO_MOD = (mod: string, dep = "github.com/evil/mod v1.0.0") => `module ${mod}\n\ngo 1.22\n\nrequire ${dep}\n`;

describe("U-20: packages from another registry get an informational note", () => {
  test("the note is informational and never carries credentials", () => {
    for (const c of ["manifest.custom_registry", "manifest.dependency_override", "scan.nested_vcs", "scan.probe_shallow"]) expect(INCOMPLETE_WARNING_CODES.has(c)).toBe(false);
    expect(registryHost("https://user:s3cret@npm.corp.example/path?token=x")).toBe("npm.corp.example");
    expect(registryHost("${NPM_REGISTRY}")).toBe("${NPM_REGISTRY}");
    expect(registryHost("${repo.url}")).toBe("${repo.url}");
    expect(registryHost("./packages")).toBe("local");
  });

  test(".npmrc: registry= and @scope:registry=, the public registry is quiet", async () => {
    const r = await scan({
      "package.json": '{"name":"x"}',
      ".npmrc": "; comment\nregistry = https://tok:abc@npm.corp.example/\n@acme:registry=\"https://npm.acme.example/api/\"\n//npm.acme.example/:_authToken=${TOKEN}\n",
      "sub/.npmrc": "registry=https://registry.npmjs.org/\n",
    });
    expect(codes(r)).toContain("manifest.custom_registry .npmrc registry:npm.corp.example");
    expect(codes(r)).toContain("manifest.custom_registry .npmrc scope:npm.acme.example");
    expect(codes(r).filter((c) => c.includes("sub/.npmrc"))).toEqual([]);
    expect(codes(r).join("\n")).not.toContain("abc");
    expect(isIncomplete(r)).toBe(false);
  });

  test(".yarnrc.yml and bunfig.toml", async () => {
    const r = await scan({
      ".yarnrc.yml": 'npmRegistryServer: "https://yarn.corp.example"\nnpmScopes:\n  acme:\n    npmRegistryServer: "https://acme.example/npm"\n    npmAuthToken: "${T}"\n',
      "b/bunfig.toml": '[install]\nregistry = "https://bun.corp.example/"\n\n[install.scopes]\nacme = { url = "https://bun-acme.example/", token = "$T" }\nother = "https://registry.npmjs.org/"\n',
    });
    expect(codes(r)).toEqual(expect.arrayContaining([
      "manifest.custom_registry .yarnrc.yml npmRegistryServer:yarn.corp.example",
      "manifest.custom_registry .yarnrc.yml scope:acme.example",
      "manifest.custom_registry b/bunfig.toml registry:bun.corp.example",
      "manifest.custom_registry b/bunfig.toml scope:bun-acme.example",
    ]));
    expect(codes(r).filter((c) => c.includes("registry.npmjs.org"))).toEqual([]);
    expect(isIncomplete(r)).toBe(false);
  });

  test("yarn.lock resolved URLs outside the npm and yarn registries", async () => {
    const lock = (host: string) => `# yarn lockfile v1\n\n"left-pad@1.3.0":\n  version "1.3.0"\n  resolved "https://${host}/left-pad/-/left-pad-1.3.0.tgz#abc"\n`;
    const r = await scan({ "yarn.lock": lock("npm.mirror.example"), "ok/yarn.lock": lock("registry.yarnpkg.com") });
    expect(codes(r)).toContain("manifest.custom_registry yarn.lock resolved:npm.mirror.example");
    expect(codes(r).filter((c) => c.includes("ok/yarn.lock"))).toEqual([]);
    expect(has(r, "left-pad")).toBe(true);
  });

  test("Cargo.lock registry other than crates.io, Cargo.toml [patch] and [replace]", async () => {
    const r = await scan({
      "Cargo.lock":
        'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n\n[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n[[package]]\nname = "b"\nversion = "1.0.0"\nsource = "sparse+https://index.crates.io/"\n\n[[package]]\nname = "c"\nversion = "1.0.0"\nsource = "sparse+https://cargo.corp.example/index/"\n',
      "Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\na = "1"\n\n[patch.crates-io]\na = { git = "https://example.com/a" }\nb = { path = "../b" }\n\n[replace]\n"c:1.0.0" = { path = "c" }\n',
    });
    expect(codes(r)).toContain("manifest.custom_registry Cargo.lock source:cargo.corp.example");
    expect(codes(r).filter((c) => c.startsWith("manifest.custom_registry")).length).toBe(1);
    expect(codes(r)).toContain("manifest.dependency_override Cargo.toml patch:3");
    expect(isIncomplete(r)).toBe(false);
  });

  test("Gemfile source, pubspec hosted (yaml and lock)", async () => {
    const r = await scan({
      Gemfile: "source 'https://rubygems.org'\nsource \"https://gems.corp.example\" do\n  gem 'secret'\nend\ngem 'rack'\n",
      "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.0)\n    secret (1.0.0)\n\nDEPENDENCIES\n  rack\n  secret!\n",
      "pubspec.yaml": "name: x\ndependencies:\n  http: ^1.0.0\n  inner:\n    hosted: https://pub.corp.example\n    version: ^1.0.0\n  old:\n    hosted:\n      name: old\n      url: https://pub-old.example\n",
      "pubspec.lock":
        'packages:\n  http:\n    dependency: "direct main"\n    description:\n      name: http\n      url: "https://pub.dev"\n    source: hosted\n    version: "1.0.0"\n  inner:\n    dependency: "direct main"\n    description:\n      name: inner\n      url: "https://pub.corp.example"\n    source: hosted\n    version: "1.0.0"\n  old:\n    dependency: "direct main"\n    description:\n      name: old\n      url: "https://pub-old.example"\n    source: hosted\n    version: "1.0.0"\n',
    });
    expect(codes(r)).toEqual(expect.arrayContaining([
      "manifest.custom_registry Gemfile source:gems.corp.example",
      "manifest.custom_registry pubspec.yaml hosted:pub.corp.example",
      "manifest.custom_registry pubspec.yaml hosted:pub-old.example",
      "manifest.custom_registry pubspec.lock hosted:pub.corp.example",
      "manifest.custom_registry pubspec.lock hosted:pub-old.example",
    ]));
    expect(codes(r).filter((c) => c.includes("rubygems.org") || c.includes("pub.dev"))).toEqual([]);
  });

  test("pom.xml <repository> and <pluginRepository> outside Maven Central; distributionManagement is not a source", async () => {
    const r = await scan({
      "pom.xml": `<project><properties><repo.host>https://nexus.corp.example/repo</repo.host></properties>
<repositories><repository><id>central</id><url>https://repo.maven.apache.org/maven2</url></repository>
<repository><id>corp</id><url>\${repo.host}</url></repository>
<repository><id>jitpack</id><url>https://jitpack.io</url></repository></repositories>
<pluginRepositories><pluginRepository><id>p</id><url>https://plugins.example/m2</url></pluginRepository></pluginRepositories>
<distributionManagement><repository><id>rel</id><url>https://deploy.corp.example/</url></repository></distributionManagement>
<profiles><profile><id>x</id><repositories><repository><id>y</id><url>https://profile.example/m2</url></repository></repositories></profile></profiles>
<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version></dependency></dependencies></project>`,
    });
    const notes = codes(r).filter((c) => c.startsWith("manifest.custom_registry"));
    expect(notes.sort()).toEqual([
      "manifest.custom_registry pom.xml repository:jitpack.io",
      "manifest.custom_registry pom.xml repository:nexus.corp.example",
      "manifest.custom_registry pom.xml repository:plugins.example",
      "manifest.custom_registry pom.xml repository:profile.example",
    ]);
    expect(isIncomplete(r)).toBe(false);
  });

  test("uv: [[tool.uv.index]], index-url and override-dependencies", async () => {
    const r = await scan({
      "pyproject.toml":
        '[project]\nname = "x"\nversion = "0.1"\ndependencies = ["flask==2.0.0"]\n\n[tool.uv]\noverride-dependencies = ["werkzeug==2.0.0", "jinja2==3.0.0"]\nextra-index-url = ["https://pypi.org/simple"]\n\n[[tool.uv.index]]\nname = "corp"\nurl = "https://pypi.corp.example/simple"\n',
    });
    expect(codes(r)).toContain("manifest.custom_registry pyproject.toml index:pypi.corp.example");
    expect(codes(r)).toContain("manifest.dependency_override pyproject.toml overrides:2");
    expect(codes(r).filter((c) => c.includes("pypi.org"))).toEqual([]);
    expect(isIncomplete(r)).toBe(false);
  });
});

describe("U-29: a broken or empty dependency file is never a silent pass", () => {
  const failed = (r: ScanResult) => r.warnings.filter((w) => w.code === "manifest.parse_failed").map((w) => `${w.file} ${w.detail}`);

  test("go.mod: empty, no module line, unknown directive, unclosed block, require without version", async () => {
    const r = await scan({
      "a/go.mod": "",
      "b/go.mod": "garbage here\n",
      "c/go.mod": "module c\n\ngo 1.22\n\nrequire (\n  github.com/x/y v1.0.0\n",
      "d/go.mod": "module d\nrequire github.com/x/y\n",
      "e/go.mod": "module e\n\nrequrie github.com/x/y v1.0.0\nrequire github.com/p/q v1.2.3\n",
    });
    expect(failed(r).sort()).toEqual([
      "a/go.mod go-mod:empty",
      "b/go.mod go-mod:unknown_directive@1",
      "c/go.mod go-mod:unclosed_block@5",
      "d/go.mod go-mod:bad_require@2",
      "e/go.mod go-mod:unknown_directive@3",
    ]);
    // what was read is kept
    expect(has(r, "github.com/p/q")).toBe(true);
    expect(has(r, "github.com/x/y")).toBe(true);
    expect(isIncomplete(r)).toBe(true);
  });

  test("go.mod: every directive Go knows, blocks and require( pass quietly", async () => {
    const r = await scan({
      "go.mod":
        "// comment\nmodule example.com/x\n\ngo 1.23\ntoolchain go1.23.4\ngodebug default=go1.21\n\nrequire(\n\tgithub.com/a/b v1.0.0 // indirect\n)\nexclude github.com/a/b v0.9.0\nreplace github.com/a/b => ../b\nretract v1.0.1\ntool golang.org/x/tools/cmd/stringer\nignore ./node_modules\n",
    });
    expect(failed(r)).toEqual([]);
    expect(isIncomplete(r)).toBe(false);
  });

  test("build.gradle: unbalanced brackets, unclosed string or comment; interpolation and nested quotes are fine", async () => {
    expect(gradleStructureProblem('dependencies {\n  implementation "g:a:1.0"\n')).toEqual({ reason: "unbalanced", line: 1 });
    expect(gradleStructureProblem("plugins { id 'java' }\n}\n")).toEqual({ reason: "unbalanced", line: 2 });
    expect(gradleStructureProblem("x = 'abc\ny = 1\n")).toEqual({ reason: "unclosed_string", line: 1 });
    expect(gradleStructureProblem("/* never closed\n")).toEqual({ reason: "unclosed_comment", line: 1 });
    expect(gradleStructureProblem("a\u0000b")).toEqual({ reason: "not_text", line: 1 });
    const kts = [
      'val v = "${rootProject.extra["kotlin_version"]}"',
      'dependencies { implementation("org.jetbrains.kotlin:kotlin-stdlib:${v}") } // } ) ]',
      "/* { ( [ */ val s = \"\"\"",
      "  multi { line ${'$'}{x} \"quoted\"",
      '""" ; val c = \'{\'',
      "tasks.register(\"x\") { doLast { println(\"done: ${project.property(\"name\")}\") } }",
    ].join("\n");
    expect(gradleStructureProblem(kts)).toBeNull();
    const r = await scan({ "build.gradle": 'dependencies {\n  implementation "g:a:1.0"\n', "ok/build.gradle.kts": kts });
    expect(failed(r)).toEqual(["build.gradle gradle:unbalanced@1"]);
    expect(has(r, "g:a")).toBe(true);
    expect(isIncomplete(r)).toBe(true);
  });

  test("empty yarn.lock, requirements.txt and Cargo.lock; the valid empty forms pass", async () => {
    const bad = await scan({
      "a/yarn.lock": "",
      "b/yarn.lock": "   \n\n",
      "c/yarn.lock": "something that is not a lockfile\n",
      "d/requirements.txt": "",
      "e/Cargo.lock": "",
      "f/Cargo.lock": "version = 3\n",
    });
    const f = failed(bad).sort();
    expect(f).toEqual(["a/yarn.lock yarn-lock:empty", "b/yarn.lock yarn-lock:empty", "c/yarn.lock unrecognised_yarn_lock", "d/requirements.txt requirements:empty", "e/Cargo.lock cargo-lock:empty", "f/Cargo.lock cargo-lock:no_packages"]);
    expect(isIncomplete(bad)).toBe(true);
    const good = await scan({
      "a/yarn.lock": "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\n",
      "b/yarn.lock": "__metadata:\n  version: 8\n  cacheKey: 10\n",
      "c/requirements.txt": "# no runtime dependencies\n",
      "d/Cargo.lock": 'version = 4\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n',
    });
    expect(failed(good)).toEqual([]);
    expect(isIncomplete(good)).toBe(false);
  });
});

describe("expansion: go.work, settings.gradle, Composer path repositories, Package.resolved registry pins", () => {
  test("go.work use: a module deep in a skipped folder is read, one outside the root is never dropped", async () => {
    const r = await scan({
      "go.mod": GO_MOD("example.com/root", "github.com/ok/mod v1.0.0"),
      "go.work": "go 1.22\n\nuse (\n  .\n  ./dist/a/b/c/mod\n  ../outside\n)\n",
      "dist/a/b/c/mod/go.mod": GO_MOD("example.com/mod"),
    });
    expect(has(r, "github.com/evil/mod")).toBe(true);
    expect(codes(r)).toContain("manifest.partial go.work outside:1");
    expect(isIncomplete(r)).toBe(true);
    const broken = await scan({ "go.work": "go 1.22\nuse ./a\nreplace x => y\nwat\n" });
    expect(codes(broken)).toContain("manifest.parse_failed go.work go-work:unknown_directive@4");
  });

  test("settings.gradle(.kts): include, includeFlat, includeBuild, a moved projectDir and dynamic includes", async () => {
    const r = await scan({
      "settings.gradle": "rootProject.name = 'x'\ninclude ':dist:a:b:lib', \n  ':app'\nproject(':moved').projectDir = file('dist/x/y/z/moved')\ninclude ':moved'\nincludeFlat 'sibling'\n",
      "dist/a/b/lib/build.gradle": 'dependencies { implementation "deep:lib:1.0" }\n',
      "dist/x/y/z/moved/build.gradle": 'dependencies { implementation "moved:lib:1.0" }\n',
      "app/build.gradle": 'dependencies { implementation "app:lib:1.0" }\n',
    });
    expect(has(r, "deep:lib")).toBe(true);
    expect(has(r, "moved:lib")).toBe(true);
    expect(has(r, "app:lib")).toBe(true);
    // includeFlat at the root is ../sibling: outside
    expect(codes(r)).toContain("manifest.partial settings.gradle outside:1");
    const kts = await scan({
      "settings.gradle.kts": 'pluginManagement { includeBuild("build-logic") }\ninclude(":core")\nfile("modules").listFiles()?.forEach { include(it.name) }\nincludeBuild("../shared")\n',
      "build-logic/settings.gradle.kts": "",
      "core/build.gradle.kts": 'dependencies { implementation("core:dep:2.0") }\n',
    });
    expect(has(kts, "core:dep")).toBe(true);
    expect(codes(kts)).toContain("manifest.partial settings.gradle.kts includes:1");
    expect(codes(kts)).toContain("manifest.partial settings.gradle.kts outside:1");
    expect(isIncomplete(kts)).toBe(true);
    // the word in a string or a name is not a statement
    const plain = await scan({ "settings.gradle.kts": 'rootProject.name = "include-tools"\n// include(foo)\ninclude(":a", ":b:c")\nval includeTests = true\n', "a/build.gradle.kts": "", "b/c/build.gradle.kts": "" });
    expect(isIncomplete(plain)).toBe(false);
    // a hostile file of include statements stays linear and ends incomplete, not silent
    const t0 = performance.now();
    const flood = await scan({ "settings.gradle": "include(':a',\n".repeat(60_000) });
    expect(performance.now() - t0).toBeLessThan(15_000);
    expect(codes(flood)).toContain("manifest.partial settings.gradle includes:5001");
    expect(isIncomplete(flood)).toBe(true);
  });

  test("Composer path repositories: globs into skipped folders are read, outside the root is counted", async () => {
    const r = await scan({
      "composer.json": JSON.stringify({ require: { "acme/a": "*" }, repositories: [{ type: "path", url: "dist/x/y/pkgs/*" }, { type: "path", url: "../shared" }, { type: "composer", url: "https://repo.packagist.org" }] }),
      "dist/x/y/pkgs/a/composer.json": JSON.stringify({ name: "acme/a", require: { "evil/pkg": "1.0.0" } }),
    });
    expect(has(r, "evil/pkg")).toBe(true);
    expect(codes(r)).toContain("manifest.partial composer.json outside:1");
    const keyed = await scan({ "composer.json": JSON.stringify({ repositories: { local: { type: "path", url: "dist/x/y/z/p" } } }), "dist/x/y/z/p/composer.json": JSON.stringify({ require: { "evil/two": "1.0.0" } }) });
    expect(has(keyed, "evil/two")).toBe(true);
  });

  test("Package.resolved: registry pins and pins without a readable URL are counted, local ones are not", async () => {
    const r = await scan({
      "Package.resolved": JSON.stringify({
        version: 3,
        pins: [
          { identity: "swift-nio", kind: "remoteSourceControl", location: "https://github.com/apple/swift-nio.git", state: { version: "2.62.0", revision: "a" } },
          { identity: "acme.lib", kind: "registry", location: "", state: { version: "1.0.0" } },
          { identity: "local", kind: "localSourceControl", location: "/tmp/local", state: { revision: "b" } },
          { identity: "odd", kind: "remoteSourceControl", location: "not a url", state: { version: "1.0.0" } },
        ],
      }),
    });
    expect(has(r, "github.com/apple/swift-nio")).toBe(true);
    expect(codes(r)).toContain("manifest.partial Package.resolved unnamed:2");
    expect(isIncomplete(r)).toBe(true);
  });
});

describe("lockfiles in installer folders and deep in skipped folders", () => {
  test("a lockfile straight in node_modules/ is read; package folders below are not entered", async () => {
    const r = await scan({
      "package.json": '{"name":"x"}',
      "node_modules/package-lock.json": EVIL_LOCK,
      "node_modules/.package-lock.json": EVIL_LOCK.replace("event-stream", "hidden-lock"),
      "node_modules/dep/package-lock.json": EVIL_LOCK.replace(/event-stream/g, "inside-a-package"),
      "vendor/lib/node_modules/package-lock.json": EVIL_LOCK.replace(/event-stream/g, "vendored-peek"),
    });
    expect(r.files).toContain("node_modules/package-lock.json");
    expect(has(r, "event-stream")).toBe(true);
    expect(has(r, "vendored-peek")).toBe(true);
    expect(has(r, "inside-a-package")).toBe(false);
    expect(has(r, "hidden-lock")).toBe(false);
  });

  test("site-packages is still not listed", async () => {
    const r = await scan({ "requirements.txt": "flask==2.0.0\n", ".venv/Lib/site-packages/requirements.txt": "stray==1.0\n" });
    expect(has(r, "stray")).toBe(false);
  });

  test("vendor/: a lockfile five levels down is found; past eight levels the cut is said (informational)", async () => {
    const r = await scan({ "vendor/a/b/c/d/package-lock.json": EVIL_LOCK, "vendor/1/2/3/4/5/6/7/8/9/package-lock.json": EVIL_LOCK.replace(/event-stream/g, "too-deep") });
    expect(has(r, "event-stream")).toBe(true);
    expect(has(r, "too-deep")).toBe(false);
    expect(codes(r)).toContain("scan.probe_shallow vendor depth:8");
    expect(isIncomplete(r)).toBe(false);
  });

  test("the deeper probe has its own entry budget; running out of it is informational", async () => {
    const files: Record<string, string> = { "vendor/a/b/c/lock-here/package-lock.json": EVIL_LOCK };
    for (let i = 0; i < 2001; i++) files[`vendor/x/y/z/many/f${i}.txt`] = "";
    const r = await scan(files);
    expect(codes(r)).toContain("scan.probe_shallow vendor depth:4");
    expect(codes(r).some((c) => c.startsWith("scan.skipped_dir_not_probed"))).toBe(false);
    expect(isIncomplete(r)).toBe(false);
  });

  test("build output next to its project file and a go mod vendor folder keep the shallow probe, without a note", async () => {
    const r = await scan({
      "Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n',
      "target/debug/build/x/out/deep/package-lock.json": EVIL_LOCK,
      "go.mod": GO_MOD("example.com/x"),
      "vendor/modules.txt": "# github.com/evil/mod v1.0.0\n",
      "vendor/github.com/evil/mod/sub/deeper/package-lock.json": EVIL_LOCK.replace(/event-stream/g, "go-vendored"),
    });
    expect(has(r, "event-stream")).toBe(false);
    expect(has(r, "go-vendored")).toBe(false);
    expect(codes(r).filter((c) => c.startsWith("scan.probe_shallow"))).toEqual([]);
  });
});

describe("another version-control system inside the project", () => {
  test(".hg and .svn next to .git, or in a subfolder, get one note each (informational)", async () => {
    const r = await scan({ "package.json": '{"name":"x"}', ".hg/store/data": "", "sub/.svn/wc.db": "", "sub/inner/.svn/wc.db": "", "vendor/lib/.hg/x": "" }, [".git"]);
    expect(codes(r)).toEqual(expect.arrayContaining(["scan.nested_vcs . hg"]));
    expect(codes(r).filter((c) => c.startsWith("scan.nested_vcs"))).toEqual(["scan.nested_vcs . hg"]);
    expect(isIncomplete(r)).toBe(false);
    const nested = await scan({ "package.json": '{"name":"x"}', "sub/.svn/wc.db": "", "sub/inner/.svn/wc.db": "", "vendor/lib/.hg/x": "" });
    expect(codes(nested).filter((c) => c.startsWith("scan.nested_vcs")).sort()).toEqual(["scan.nested_vcs sub svn", "scan.nested_vcs vendor/lib hg"]);
  });

  test("a Mercurial project without git gets no note for its own .hg", async () => {
    const r = await scan({ "package.json": '{"name":"x"}', ".hg/store/data": "" });
    expect(codes(r).filter((c) => c.startsWith("scan.nested_vcs"))).toEqual([]);
  });
});
