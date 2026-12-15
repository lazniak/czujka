// Parsers on small fixtures written in each format's real shape (cut down from real files).
import { describe, expect, test } from "bun:test";
import type { Component } from "../../src/core/types.ts";
import type { ParseContext } from "../../src/scan/parsers/common.ts";
import {
  findParser,
  parseBuildGradle, gradleProperties,
  parseBunLock,
  parseCargoLock,
  parseCargoToml,
  parseComposerJson,
  parseComposerLock,
  parseCompose,
  parseCsproj,
  parseDenoLock,
  parseDirectoryPackagesProps,
  parseDockerfile,
  parseGemfileLock,
  parseGlobalJson,
  parseGoMod,
  parseGoSum,
  parseGradleLockfile,
  parseMixLock,
  parseNodeVersionFile,
  parseNugetLock,
  parsePackageJson,
  parsePackageLock,
  parsePackagesConfig,
  parsePdmLock,
  parsePipfileLock,
  parsePackageResolved,
  parsePnpmLock,
  parsePodfileLock,
  parsePoetryLock,
  parsePom,
  parsePubspecLock,
  parsePyproject,
  parsePythonVersionFile,
  parseRequirements,
  parseRuntimeTxt,
  parseToolVersions,
  parseUvLock,
  parseVersionCatalog,
  parseWorkflow,
  parseYarnLock,
} from "../../src/scan/parsers/index.ts";

const noFiles: ParseContext = { read: () => null };
const files = (m: Record<string, string>): ParseContext => ({ read: (p) => m[p] ?? null });

/** Compact view: "name@version" or "name~spec", with flags. */
const view = (cs: Component[]) => cs.map((c) => `${c.name}${c.version ? "@" + c.version : "~" + c.spec}${c.direct ? " D" : ""}${c.dev ? " dev" : ""}`).sort();
const find = (cs: Component[], name: string) => cs.find((c) => c.name === name);

describe("npm", () => {
  test("package-lock v3 with workspaces, aliases, dev and links", () => {
    const lock = JSON.stringify({
      name: "app",
      lockfileVersion: 3,
      packages: {
        "": { name: "app", workspaces: ["packages/a"], dependencies: { lodash: "^4.17.20", "str-alias": "npm:string-width@^4" }, devDependencies: { jest: "^29.0.0" } },
        "node_modules/lodash": { version: "4.17.20", resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz" },
        "node_modules/jest": { version: "29.7.0", dev: true },
        "node_modules/str-alias": { name: "string-width", version: "4.2.3" },
        "node_modules/a": { resolved: "packages/a", link: true },
        "packages/a": { name: "a", version: "1.0.0", dependencies: { ms: "2.1.3" } },
        "packages/a/node_modules/ms": { version: "2.1.3" },
        "node_modules/jest/node_modules/chalk": { version: "4.1.2", dev: true },
      },
    });
    expect(view(parsePackageLock(lock, "package-lock.json").components)).toEqual(["chalk@4.1.2 dev", "jest@29.7.0 D dev", "lodash@4.17.20 D", "ms@2.1.3 D", "string-width@4.2.3 D"]);
    const c = find(parsePackageLock(lock, "package-lock.json").components, "lodash")!;
    expect(c.purl).toBe("pkg:npm/lodash@4.17.20");
    expect(c.sourceFile).toBe("package-lock.json");
  });

  test("package-lock v1 nested tree", () => {
    const lock = JSON.stringify({
      lockfileVersion: 1,
      dependencies: {
        express: { version: "4.17.1", dependencies: { debug: { version: "2.6.9" } } },
        mocha: { version: "10.0.0", dev: true },
        mine: { version: "github:user/mine#abc" },
        alias: { version: "npm:left-pad@1.3.0" },
      },
    });
    expect(view(parsePackageLock(lock, "x").components)).toEqual(["debug@2.6.9", "express@4.17.1", "left-pad@1.3.0", "mine~github:user/mine#abc", "mocha@10.0.0 dev"]);
  });

  test("pnpm-lock v6", () => {
    const y = `lockfileVersion: '6.0'

dependencies:
  react:
    specifier: ^18.2.0
    version: 18.2.0

devDependencies:
  typescript:
    specifier: ^5.0.0
    version: 5.4.5

packages:

  /js-tokens@4.0.0:
    resolution: {integrity: sha512-x}
    dev: false

  /react@18.2.0:
    resolution: {integrity: sha512-y}
    engines: {node: '>=0.10.0'}
    dependencies:
      loose-envify: 1.4.0
    dev: false

  /typescript@5.4.5:
    resolution: {integrity: sha512-z}
    hasBin: true
    dev: true

  /@babel/core@7.24.0(supports-color@8.1.1):
    resolution: {integrity: sha512-w}
    dev: true
`;
    expect(view(parsePnpmLock(y, "pnpm-lock.yaml").components)).toEqual(["@babel/core@7.24.0 dev", "js-tokens@4.0.0", "react@18.2.0 D", "typescript@5.4.5 D dev"]);
  });

  test("pnpm-lock v9 with snapshots reachability and aliases", () => {
    const y = `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true

importers:

  .:
    dependencies:
      react:
        specifier: ^18.2.0
        version: 18.2.0
      sw:
        specifier: npm:string-width@4.2.3
        version: string-width@4.2.3
    devDependencies:
      vitest:
        specifier: ^1.0.0
        version: 1.6.0(@types/node@20.0.0)

packages:

  js-tokens@4.0.0:
    resolution: {integrity: sha512-a}

  react@18.2.0:
    resolution: {integrity: sha512-b}

  string-width@4.2.3:
    resolution: {integrity: sha512-c}

  vitest@1.6.0:
    resolution: {integrity: sha512-d}

  tinypool@0.8.4:
    resolution: {integrity: sha512-e}

snapshots:

  js-tokens@4.0.0: {}

  react@18.2.0:
    dependencies:
      js-tokens: 4.0.0

  string-width@4.2.3: {}

  vitest@1.6.0(@types/node@20.0.0):
    dependencies:
      tinypool: 0.8.4
      js-tokens: 4.0.0

  tinypool@0.8.4: {}
`;
    expect(view(parsePnpmLock(y, "pnpm-lock.yaml").components)).toEqual(["js-tokens@4.0.0", "react@18.2.0 D", "string-width@4.2.3 D", "tinypool@0.8.4 dev", "vitest@1.6.0 D dev"]);
  });

  test("pnpm-lock v5 keys", () => {
    const y = `lockfileVersion: 5.4
specifiers:
  lodash: ^4.17.0
dependencies:
  lodash: 4.17.21
packages:
  /lodash/4.17.21:
    resolution: {integrity: sha512-x}
    dev: false
  /@types/react/18.0.0_react@18.2.0:
    dev: true
`;
    expect(view(parsePnpmLock(y, "p").components)).toEqual(["@types/react@18.0.0 dev", "lodash@4.17.21 D"]);
  });

  test("yarn.lock v1", () => {
    const y = `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@babel/code-frame@^7.0.0", "@babel/code-frame@^7.10.4":
  version "7.12.13"
  resolved "https://registry.yarnpkg.com/@babel/code-frame/-/code-frame-7.12.13.tgz#dcfc826beef65e75c50e21d3837d7d95798dd658"
  integrity sha512-HV1Cm0Q3ZrpCR93tkWOYiuYIgLxZXZFVG2VgK+MBWjUqZTundupbfx2aXarXuw5Ko5aMcjtJgbSs4vUGBS5v6g==
  dependencies:
    "@babel/highlight" "^7.12.13"

lodash@4.17.20, lodash@^4.17.15:
  version "4.17.20"

"string-width-cjs@npm:string-width@^4.2.0":
  version "4.2.3"

"local@file:../local":
  version "1.0.0"
`;
    expect(view(parseYarnLock(y, "yarn.lock").components)).toEqual(["@babel/code-frame@7.12.13", "lodash@4.17.20", "string-width@4.2.3"]);
  });

  test("yarn.lock berry", () => {
    const y = `# This file is generated by running "yarn install" inside your project.
__metadata:
  version: 8
  cacheKey: 10c0

"@babel/core@npm:^7.0.0, @babel/core@npm:^7.12.3":
  version: 7.24.0
  resolution: "@babel/core@npm:7.24.0"
  dependencies:
    "@babel/types": "npm:^7.24.0"
  checksum: 10c0/abc
  languageName: node
  linkType: hard

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  languageName: unknown
  linkType: soft

"resolve@patch:resolve@npm%3A^1.22.0#~builtin<compat/resolve>":
  version: 1.22.8
  resolution: "resolve@patch:resolve@npm%3A1.22.8#~builtin<compat/resolve>::version=1.22.8&hash=c3c19d"

"resolve@npm:^1.22.0":
  version: 1.22.8
  resolution: "resolve@npm:1.22.8"
`;
    // the patched registry release keeps its version (and merges with the plain entry in the scan)
    expect(view(parseYarnLock(y, "yarn.lock").components)).toEqual(["@babel/core@7.24.0", "resolve@1.22.8", "resolve@1.22.8"]);
    const git = '__metadata:\n  version: 8\n\n"evil@https://github.com/x/evil.git#commit=abc":\n  version: 1.0.0\n  resolution: "evil@https://github.com/x/evil.git#commit=abc"\n';
    expect(view(parseYarnLock(git, "yarn.lock").components)).toEqual(["evil~direct:git"]);
  });

  test("bun.lock (JSONC)", () => {
    const b = `{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": { "hono": "^4.0.0" },
      "devDependencies": { "@types/bun": "1.3.4", },
    },
  },
  "packages": {
    "@types/bun": ["@types/bun@1.3.4", "", { "dependencies": { "bun-types": "1.3.4" } }, "sha512-a"],
    "bun-types": ["bun-types@1.3.4", "", { "dependencies": { "@types/node": "*" } }, "sha512-b"],
    "@types/node": ["@types/node@20.0.0", "", {}, "sha512-c"],
    "hono": ["hono@4.6.0", "", {}, "sha512-d"],
    "hono/ms": ["ms@2.1.3", "", {}, "sha512-e"],
    "app": ["app@workspace:."],
  }
}`;
    expect(view(parseBunLock(b, "bun.lock").components)).toEqual(["@types/bun@1.3.4 D dev", "@types/node@20.0.0 dev", "bun-types@1.3.4 dev", "hono@4.6.0 D", "ms@2.1.3"]);
  });

  // T-04 (security review 3): a dependency from outside the registry keeps its name and gets no version; local
  // folders are refs (inside the root) or counted as outside; workspace members are skipped
  test("package.json: exact, ranges, aliases, non-registry sources, local refs, engines", () => {
    const p = JSON.stringify({
      dependencies: { lodash: "4.17.20", express: "^4.18.0", foo: "npm:bar@^2.0.0", mine: "file:../mine", ws: "workspace:*", gh: "github:user/repo", short: "user/repo", tar: "https://x/y.tgz", local: "file:./libs/local", cat: "catalog:" },
      devDependencies: { jest: "~29.0.0", pkgtar: "file:./vendor/pkg-1.0.0.tgz" },
      optionalDependencies: { fsevents: "2.3.3" },
      engines: { node: ">=18" },
    });
    const o = parsePackageJson(p, "package.json");
    const cs = o.components;
    expect(view(cs)).toEqual(["bar~^2.0.0 D", "cat~catalog: D", "express~^4.18.0 D", "fsevents@2.3.3 D", "gh~direct:git D", "jest~~29.0.0 D dev", "lodash@4.17.20 D", "nodejs~>=18 D", "pkgtar~direct:file D dev", "short~direct:git D", "tar~direct:url D"]);
    expect(o.warnings).toEqual([{ code: "manifest.partial", file: "package.json", detail: "outside:1" }]);
    expect(o.refs).toEqual([{ dir: "libs/local", files: ["package.json"] }]);
    expect(find(cs, "nodejs")).toMatchObject({ kind: "runtime", ecosystem: "runtime" });
    const pinned = parsePackageJson(JSON.stringify({ engines: { node: "18.x" } }), "p").components;
    expect(pinned[0]!.version).toBe("18");
  });
});

describe("PyPI", () => {
  test("requirements with -r include, markers, hashes, options and dev naming", () => {
    const ctx = files({ "reqs/base.txt": "Django==3.2.0\n-r ../cycle.txt\n", "cycle.txt": "-r requirements.txt\n", "constraints.txt": "evil-pkg==1.0\n" });
    const main = `# comment
-r reqs/base.txt
-c constraints.txt
--index-url https://pypi.org/simple
requests[security]==2.25.1 ; python_version >= "3.6" \\
    --hash=sha256:abc
flask>=2.0,<3
numpy
-e git+https://github.com/x/y.git#egg=y
pkg @ https://example.com/pkg.whl
./local
Jinja2===3.0.0
`;
    const o = parseRequirements(main, "requirements.txt", ctx);
    // T-04: "#egg=" and "name @ url" keep the name; ./local is a folder inside the root (a ref, no warning)
    expect(view(o.components)).toEqual(["django@3.2.0 D", "flask~>=2.0,<3 D", "jinja2@3.0.0 D", "numpy~* D", "pkg~direct:url D", "requests@2.25.1 D", "y~direct:git D"]);
    expect(o.warnings).toEqual([]);
    expect(o.refs).toEqual([{ dir: "local", files: ["pyproject.toml", "setup.py", "setup.cfg"] }]);
    expect(find(o.components, "django")!.sourceFile).toBe("reqs/base.txt");
    expect(find(o.components, "requests")!.purl).toBe("pkg:pypi/requests@2.25.1");
    expect(parseRequirements("pytest==8.0.0\n", "requirements-dev.txt", noFiles).components[0]!.dev).toBe(true);
    expect(parseRequirements("-r missing.txt\n", "requirements.txt", noFiles).warnings[0]!.code).toBe("manifest.include_missing");
  });

  test("poetry.lock (old category and new groups)", () => {
    const t = `[[package]]
name = "requests"
version = "2.31.0"
description = "x"
optional = false
python-versions = ">=3.7"
groups = ["main"]

[[package]]
name = "pytest"
version = "8.0.0"
category = "dev"

[[package]]
name = "local-lib"
version = "0.1.0"

[package.source]
type = "directory"
url = "../local-lib"
`;
    expect(view(parsePoetryLock(t, "poetry.lock").components)).toEqual(["pytest@8.0.0 dev", "requests@2.31.0"]);
  });

  test("uv.lock with dev groups", () => {
    const t = `version = 1
requires-python = ">=3.11"

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "httpx" },
]

[package.dev-dependencies]
dev = [
    { name = "pytest" },
]

[[package]]
name = "httpx"
version = "0.27.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "idna" },
]

[[package]]
name = "idna"
version = "3.7"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.2.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "pluggy" }]

[[package]]
name = "pluggy"
version = "1.5.0"
source = { registry = "https://pypi.org/simple" }
`;
    expect(view(parseUvLock(t, "uv.lock").components)).toEqual(["httpx@0.27.0 D", "idna@3.7", "pluggy@1.5.0 dev", "pytest@8.2.0 D dev"]);
  });

  test("Pipfile.lock and pdm.lock", () => {
    const pl = JSON.stringify({ _meta: {}, default: { django: { version: "==4.2.1" }, mine: { path: "." } }, develop: { black: { version: "==24.1.0" } } });
    expect(view(parsePipfileLock(pl, "Pipfile.lock").components)).toEqual(["black@24.1.0 dev", "django@4.2.1"]);
    const pdm = `[[package]]
name = "urllib3"
version = "2.2.1"
groups = ["default"]

[[package]]
name = "ruff"
version = "0.4.0"
groups = ["lint"]
`;
    expect(view(parsePdmLock(pdm, "pdm.lock").components)).toEqual(["ruff@0.4.0 dev", "urllib3@2.2.1"]);
  });

  test("pyproject: PEP 621, PEP 735, Poetry groups, requires-python", () => {
    const t = `[project]
name = "x"
requires-python = ">=3.10"
dependencies = ["requests>=2.28", "Django==4.2.0", "pkg @ https://x/y.whl"]

[project.optional-dependencies]
test = ["pytest==8.0.0"]
fast = ["orjson"]

[dependency-groups]
lint = ["ruff==0.4.0", {include-group = "test"}]

[tool.poetry.dependencies]
python = "^3.11"
flask = "2.3.0"
numpy = { version = "^1.26" }
mylib = { path = "../mylib" }

[tool.poetry.group.dev.dependencies]
mypy = "^1.8"
`;
    const o = parsePyproject(t, "pyproject.toml");
    // T-04: "pkg @ url" keeps the name; ../mylib lies outside the root (manifest.partial, dropped by a lockfile)
    expect(view(o.components)).toEqual(["django@4.2.0 D", "flask@2.3.0 D", "mypy~^1.8 D dev", "numpy~^1.26 D", "orjson~* D", "pkg~direct:url D", "pytest@8.0.0 D dev", "python@3.11 D", "python~>=3.10 D", "requests~>=2.28 D", "ruff@0.4.0 D dev"]);
    expect(o.warnings).toEqual([{ code: "manifest.partial", file: "pyproject.toml", detail: "outside:1" }]);
  });

  // T-03: dependencies computed by the build backend are read from the files it names, or reported
  test("pyproject: dynamic dependencies", () => {
    const dyn = '[project]\nname = "x"\ndynamic = ["dependencies"]\n';
    expect(parsePyproject(dyn, "pyproject.toml").warnings).toEqual([{ code: "manifest.unsupported", file: "pyproject.toml", detail: "pyproject.toml:dynamic" }]);
    const st = dyn + '\n[tool.setuptools.dynamic]\ndependencies = {file = ["requirements.txt"]}\n';
    const read = parsePyproject(st, "pyproject.toml", files({ "requirements.txt": "evil-pkg==1.0\n" }));
    expect(view(read.components)).toEqual(["evil-pkg@1.0 D"]);
    expect(read.warnings).toEqual([]);
    // the named file is missing: not read, reported
    expect(parsePyproject(st, "pyproject.toml", noFiles).warnings).toEqual([{ code: "manifest.unsupported", file: "pyproject.toml", detail: "pyproject.toml:dynamic" }]);
    // hatch requirements_txt hook (default file) and Poetry 2 ([tool.poetry.dependencies] fills dynamic dependencies)
    // (U-12: each table counts only with its own build backend, and the list must not be empty)
    const hatch = dyn + '\n[build-system]\nbuild-backend = "hatchling.build"\n\n[tool.hatch.metadata.hooks.requirements_txt]\n';
    expect(view(parsePyproject(hatch, "pyproject.toml", files({ "requirements.txt": "flask==2.0.0\n" })).components)).toEqual(["flask@2.0.0 D"]);
    const poetry = dyn + '\n[build-system]\nbuild-backend = "poetry.core.masonry.api"\n\n[tool.poetry.dependencies]\npython = "^3.11"\nrequests = "2.31.0"\n';
    expect(parsePyproject(poetry, "pyproject.toml").warnings).toEqual([]);
    const dynamicWarn = [{ code: "manifest.unsupported", file: "pyproject.toml", detail: "pyproject.toml:dynamic" }];
    // a table of another backend, an empty Poetry table, an empty requirements file: reported
    expect(parsePyproject(dyn + '\n[tool.poetry.dependencies]\nrequests = "2.31.0"\n', "pyproject.toml").warnings).toEqual(dynamicWarn);
    expect(parsePyproject(poetry.replace('requests = "2.31.0"\n', ""), "pyproject.toml").warnings).toEqual(dynamicWarn);
    expect(parsePyproject(st, "pyproject.toml", files({ "requirements.txt": "# nothing\n" })).warnings).toEqual(dynamicWarn);
    // only the version is dynamic: nothing to report
    expect(parsePyproject('[project]\nname = "x"\ndynamic = ["version"]\ndependencies = ["flask"]\n', "pyproject.toml").warnings).toEqual([]);
  });
});

describe("crates.io and Go", () => {
  test("Cargo.lock: registry only, direct from workspace members", () => {
    const t = `version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "serde",
 "tokio 1.36.0",
]

[[package]]
name = "serde"
version = "1.0.197"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "tokio"
version = "1.36.0"
source = "sparse+https://index.crates.io/"

[[package]]
name = "mio"
version = "0.8.11"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "forked"
version = "0.1.0"
source = "git+https://github.com/x/forked#abc"
`;
    // T-04: a git crate is not a crates.io release, its name is still checked
    expect(view(parseCargoLock(t, "Cargo.lock").components)).toEqual(["forked~direct:git", "mio@0.8.11", "serde@1.0.197 D", "tokio@1.36.0 D"]);
  });

  test("Cargo.toml: git dependency keeps its name, workspace members and local paths become refs", () => {
    const t = '[workspace]\nmembers = ["crates/*", "vendor/fork"]\n\n[dependencies]\nevil = { git = "https://example.invalid/evil.git" }\ninner = { path = "crates/inner" }\n';
    const o = parseCargoToml(t, "Cargo.toml");
    expect(view(o.components)).toEqual(["evil~direct:git D"]);
    expect(o.refs).toEqual([
      { dir: "crates/*", files: ["cargo.toml"] },
      { dir: "vendor/fork", files: ["cargo.toml"] },
      { dir: "crates/inner", files: ["cargo.toml"] },
    ]);
    expect(o.warnings).toEqual([]);
  });

  test("Cargo.toml: tables, renames, targets, path and workspace skipped", () => {
    const t = `[package]
name = "app"
rust-version = "1.70"

[dependencies]
serde = { version = "1.0", features = ["derive"] }
time = "=0.3.20"
local = { path = "../local" }
shared = { workspace = true }
renamed = { package = "real-crate", version = "2" }

[dev-dependencies]
criterion = "0.5"

[target.'cfg(windows)'.dependencies]
winapi = "0.3"
`;
    const o = parseCargoToml(t, "Cargo.toml");
    expect(view(o.components)).toEqual(["criterion~0.5 D dev", "real-crate~2 D", "rust@1.70 D", "serde~1.0 D", "time@0.3.20 D", "winapi~0.3 D"]);
    // ../local lies outside the root: counted (the scan drops it when a Cargo.lock covers the folder)
    expect(o.warnings).toEqual([{ code: "manifest.partial", file: "Cargo.toml", detail: "outside:1" }]);
  });

  test("go.mod: require blocks, indirect, replace, toolchain", () => {
    const m = `module example.com/app

go 1.21

toolchain go1.21.5

require (
	github.com/gin-gonic/gin v1.9.0
	golang.org/x/net v0.17.0 // indirect
	example.com/local v1.0.0
)

require github.com/pkg/errors v0.9.1

replace example.com/local => ../local
replace golang.org/x/net v0.17.0 => golang.org/x/net v0.23.0
`;
    const cs = parseGoMod(m, "go.mod").components;
    expect(view(cs)).toEqual(["github.com/gin-gonic/gin@v1.9.0 D", "github.com/pkg/errors@v0.9.1 D", "go@1.21 D", "golang.org/x/net@v0.23.0", "stdlib@1.21.5 D"]);
    expect(find(cs, "github.com/gin-gonic/gin")!.purl).toBe("pkg:golang/github.com/gin-gonic/gin@v1.9.0");
  });

  test("go.sum: highest version per module, go.mod lines ignored", () => {
    const s = `github.com/pkg/errors v0.8.1/go.mod h1:a=
github.com/pkg/errors v0.8.1 h1:b=
github.com/pkg/errors v0.9.1 h1:c=
golang.org/x/text v0.3.0/go.mod h1:d=
`;
    expect(view(parseGoSum(s, "go.sum").components)).toEqual(["github.com/pkg/errors@v0.9.1"]);
  });
});

describe("Maven", () => {
  test("pom.xml: properties, dependencyManagement, local parent, scopes, ranges", () => {
    const parent = `<project><groupId>com.acme</groupId><artifactId>parent</artifactId><version>1.0</version>
<properties><log4j.version>2.14.1</log4j.version></properties>
<dependencyManagement><dependencies>
  <dependency><groupId>org.springframework</groupId><artifactId>spring-core</artifactId><version>5.3.17</version></dependency>
</dependencies></dependencyManagement></project>`;
    const child = `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent><groupId>com.acme</groupId><artifactId>parent</artifactId><version>1.0</version></parent>
  <artifactId>app</artifactId>
  <properties><jackson.version>2.9.10</jackson.version></properties>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>\${log4j.version}</version></dependency>
    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>\${jackson.version}</version></dependency>
    <dependency><groupId>org.springframework</groupId><artifactId>spring-core</artifactId></dependency>
    <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version><scope>test</scope></dependency>
    <dependency><groupId>com.acme</groupId><artifactId>sibling</artifactId><version>\${project.version}</version></dependency>
    <dependency><groupId>x</groupId><artifactId>ranged</artifactId><version>[1.0,2.0)</version></dependency>
    <dependency><groupId>x</groupId><artifactId>unknown</artifactId><version>\${nope}</version></dependency>
  </dependencies>
</project>`;
    const cs = parsePom(child, "app/pom.xml", files({ "pom.xml": parent })).components;
    expect(view(cs)).toEqual([
      "com.acme:sibling@1.0 D",
      "com.fasterxml.jackson.core:jackson-databind@2.9.10 D",
      "junit:junit@4.12 D dev",
      "org.apache.logging.log4j:log4j-core@2.14.1 D",
      "org.springframework:spring-core@5.3.17 D",
      "x:ranged~[1.0,2.0) D",
      "x:unknown~${nope} D",
    ]);
    expect(find(cs, "org.apache.logging.log4j:log4j-core")!.purl).toBe("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
  });

  test("gradle.lockfile and build.gradle(.kts)", () => {
    const lock = `# This is a Gradle generated file for dependency locking.
com.google.guava:guava:31.1-jre=compileClasspath,runtimeClasspath
junit:junit:4.13.2=testCompileClasspath,testRuntimeClasspath
empty=annotationProcessor
`;
    expect(view(parseGradleLockfile(lock, "gradle.lockfile").components)).toEqual(["com.google.guava:guava@31.1-jre", "junit:junit@4.13.2 dev"]);
    const groovy = `def jacksonVersion = '2.13.0'
ext { springVersion = "5.3.20" }
dependencies {
    implementation 'org.apache.commons:commons-text:1.9'
    implementation "com.fasterxml.jackson.core:jackson-databind:$jacksonVersion"
    implementation "org.springframework:spring-web:\${springVersion}"
    testImplementation group: 'junit', name: 'junit', version: '4.12'
    implementation 'com.squareup.okhttp3:okhttp:4.+'
    // implementation 'commented:out:1.0'
    implementation platform('org.springframework.boot:spring-boot-dependencies:3.2.0')
}`;
    expect(view(parseBuildGradle(groovy, "build.gradle").components)).toEqual([
      "com.fasterxml.jackson.core:jackson-databind@2.13.0 D",
      "com.squareup.okhttp3:okhttp~4.+ D",
      "junit:junit@4.12 D dev",
      "org.apache.commons:commons-text@1.9 D",
      "org.springframework.boot:spring-boot-dependencies@3.2.0 D",
      "org.springframework:spring-web@5.3.20 D",
    ]);
    const kts = `val ktorVersion = "2.3.0"
dependencies {
    implementation("io.ktor:ktor-server-core:$ktorVersion")
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.0")
}`;
    expect(view(parseBuildGradle(kts, "build.gradle.kts").components)).toEqual(["io.ktor:ktor-server-core@2.3.0 D", "org.junit.jupiter:junit-jupiter@5.10.0 D dev"]);
  });

  test("gradle.properties: versions from the module folder and the root, the script and the nearer file win", () => {
    const files: Record<string, string> = {
      "gradle.properties": "# root\nspringVersion=6.1.0\nguavaVersion = 30.0-jre\nktorVersion: 2.0.0\nbad=${x}\n",
      "app/gradle.properties": "guavaVersion=32.1.3-jre\n",
    };
    const ctx = { read: (r: string) => files[r] ?? null };
    const kts = `val ktorVersion = "2.3.0"
dependencies {
    implementation("org.springframework:spring-core:$springVersion")
    implementation("com.google.guava:guava:\${guavaVersion}")
    implementation("io.ktor:ktor-server-core:$ktorVersion")
    implementation("org.slf4j:slf4j-api:$bad")
}`;
    expect(view(parseBuildGradle(kts, "app/build.gradle.kts", ctx).components)).toEqual([
      "com.google.guava:guava@32.1.3-jre D",
      "io.ktor:ktor-server-core@2.3.0 D",
      "org.slf4j:slf4j-api~$bad D",
      "org.springframework:spring-core@6.1.0 D",
    ]);
    expect(gradleProperties("build.gradle", undefined).size).toBe(0);
  });

  test("version catalog", () => {
    const t = `[versions]
ktor = "2.3.0"
[libraries]
ktor-core = { module = "io.ktor:ktor-server-core", version.ref = "ktor" }
guava = "com.google.guava:guava:32.0.0-jre"
okio = { group = "com.squareup.okio", name = "okio", version = { strictly = "3.6.0" } }
`;
    expect(view(parseVersionCatalog(t, "gradle/libs.versions.toml").components)).toEqual(["com.google.guava:guava@32.0.0-jre D", "com.squareup.okio:okio@3.6.0 D", "io.ktor:ktor-server-core@2.3.0 D"]);
  });
});

describe("NuGet", () => {
  test("packages.lock.json", () => {
    const j = JSON.stringify({
      version: 1,
      dependencies: {
        "net8.0": {
          "Newtonsoft.Json": { type: "Direct", requested: "[13.0.1, )", resolved: "13.0.1" },
          "System.Text.Json": { type: "Transitive", resolved: "8.0.0" },
          MyLib: { type: "Project" },
        },
      },
    });
    expect(view(parseNugetLock(j, "packages.lock.json").components)).toEqual(["newtonsoft.json@13.0.1 D", "system.text.json@8.0.0"]);
  });
  test("csproj with central versions, child Version element and PrivateAssets", () => {
    const props = `<Project><ItemGroup><PackageVersion Include="Serilog" Version="3.1.1" /></ItemGroup>
<ItemGroup><GlobalPackageReference Include="Nerdbank.GitVersioning" Version="3.6.133" /></ItemGroup></Project>`;
    const csproj = `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="12.0.3" />
    <PackageReference Include="Serilog" />
    <PackageReference Include="Dapper"><Version>2.1.28</Version></PackageReference>
    <PackageReference Include="StyleCop.Analyzers" Version="1.1.118" PrivateAssets="all" />
    <PackageReference Include="Floating" Version="1.*" />
  </ItemGroup>
</Project>`;
    const cs = parseCsproj(csproj, "src/App/App.csproj", files({ "Directory.Packages.props": props })).components;
    expect(view(cs)).toEqual(["dapper@2.1.28 D", "floating~1.* D", "newtonsoft.json@12.0.3 D", "serilog@3.1.1 D", "stylecop.analyzers@1.1.118 D dev"]);
    expect(view(parseDirectoryPackagesProps(props, "Directory.Packages.props").components)).toEqual(["nerdbank.gitversioning@3.6.133 D dev"]);
  });
  test("packages.config and global.json", () => {
    const pc = `<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="jQuery" version="3.4.1" targetFramework="net48" />
  <package id="Microsoft.CodeDom.Providers.DotNetCompilerPlatform" version="2.0.1" developmentDependency="true" />
</packages>`;
    expect(view(parsePackagesConfig(pc, "packages.config").components)).toEqual(["jquery@3.4.1 D", "microsoft.codedom.providers.dotnetcompilerplatform@2.0.1 D dev"]);
    expect(view(parseGlobalJson('{"sdk":{"version":"6.0.400","rollForward":"latestFeature"}}', "global.json").components)).toEqual(["dotnet@6.0.400 D"]);
  });
});

describe("Packagist, RubyGems, Hex, Pub", () => {
  test("composer.lock and composer.json", () => {
    const lock = JSON.stringify({ packages: [{ name: "monolog/monolog", version: "2.9.1" }, { name: "symfony/http-kernel", version: "v5.4.20" }, { name: "acme/fork", version: "dev-main" }], "packages-dev": [{ name: "phpunit/phpunit", version: "9.6.0" }] });
    expect(view(parseComposerLock(lock, "composer.lock").components)).toEqual(["acme/fork~dev-main", "monolog/monolog@2.9.1", "phpunit/phpunit@9.6.0 dev", "symfony/http-kernel@5.4.20"]);
    const json = JSON.stringify({ require: { php: "^8.1", "ext-json": "*", "monolog/monolog": "^2.0", "guzzlehttp/guzzle": "7.5.0" }, "require-dev": { "phpunit/phpunit": "^9.5" } });
    expect(view(parseComposerJson(json, "composer.json").components)).toEqual(["guzzlehttp/guzzle@7.5.0 D", "monolog/monolog~^2.0 D", "php@8.1 D", "phpunit/phpunit~^9.5 D dev"]);
  });
  test("Gemfile.lock", () => {
    const g = `GIT
  remote: https://github.com/x/y.git
  revision: abc
  specs:
    forked (1.0.0)

GEM
  remote: https://rubygems.org/
  specs:
    actionpack (7.0.4)
      rack (~> 2.0)
    nokogiri (1.15.4-x86_64-linux)
      racc (~> 1.4)
    rack (2.2.6)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  actionpack (~> 7.0)
  forked!
  nokogiri

RUBY VERSION
   ruby 3.2.2p53

BUNDLED WITH
   2.4.10
`;
    // T-04: a gem from a GIT section is not a RubyGems release, its name is still checked
    expect(view(parseGemfileLock(g, "Gemfile.lock").components)).toEqual(["actionpack@7.0.4 D", "forked~direct:git D", "nokogiri@1.15.4 D", "rack@2.2.6", "ruby@3.2.2 D"]);
  });
  test("mix.lock and pubspec.lock", () => {
    const mix = `%{
  "jason": {:hex, :jason, "1.4.1", "af1504e35f629ddcdd6addb3513c3853991f694921b1b9368b0bd32beb9f1b63", [:mix], [{:decimal, "~> 1.0 or ~> 2.0", [hex: :decimal, repo: "hexpm", optional: true]}], "hexpm", "fbb01ecdfd565b56261302f7e1fcc27c4fb8f32d56eab74db621fc154604a7a1"},
  "phoenix": {:hex, :phoenix, "1.7.10", "abc", [:mix], [], "hexpm", "def"},
  "dep_git": {:git, "https://github.com/x/y.git", "abc", []},
}`;
    // T-04: a git dependency keeps its name
    expect(view(parseMixLock(mix, "mix.lock").components)).toEqual(["dep_git~direct:git", "jason@1.4.1", "phoenix@1.7.10"]);
    const pub = `packages:
  http:
    dependency: "direct main"
    description:
      name: http
      sha256: "abc"
      url: "https://pub.dev"
    source: hosted
    version: "1.1.0"
  lints:
    dependency: "direct dev"
    source: hosted
    version: "3.0.0"
  meta:
    dependency: transitive
    source: hosted
    version: "1.11.0"
  flutter:
    dependency: "direct main"
    source: sdk
    version: "0.0.0"
  forked:
    dependency: "direct main"
    source: git
    version: "0.1.0"
  mine:
    dependency: "direct main"
    source: path
    version: "0.1.0"
sdks:
  dart: ">=3.2.0 <4.0.0"
`;
    // git packages keep their name (T-04); sdk and path packages are local
    expect(view(parsePubspecLock(pub, "pubspec.lock").components)).toEqual(["forked~direct:git D", "http@1.1.0 D", "lints@3.0.0 D dev", "meta@1.11.0"]);
  });
});

describe("Actions, images, runtimes", () => {
  test("workflow uses: tags, SHA with version comment, branches, local, docker, reusable", () => {
    const w = `name: ci
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@b39b52d1213e96004bfcb1c61a8a6fa8ab84f3e8 # v4.0.1
      - uses: tj-actions/changed-files@main
      - uses: ./.github/actions/local
      - uses: docker://alpine:3.18
      - uses: "github/codeql-action/init@v3"
  call:
    uses: octo/reusable/.github/workflows/build.yml@v1.2.0
`;
    const cs = parseWorkflow(w, ".github/workflows/ci.yml").components;
    expect(view(cs)).toEqual(["actions/checkout@v4 D", "actions/setup-node@v4.0.1 D", "alpine-linux@3.18 D", "alpine@3.18 D", "github/codeql-action@v3 D", "octo/reusable@v1.2.0 D", "tj-actions/changed-files~main D"]);
    expect(find(cs, "actions/checkout")).toMatchObject({ ecosystem: "GitHub Actions", kind: "action", purl: "pkg:githubactions/actions/checkout@v4" });
  });

  test("Dockerfile: ARG substitution, stages, scratch, platform, derived runtimes", () => {
    const d = `# syntax=docker/dockerfile:1
ARG NODE_VERSION=18
FROM --platform=$BUILDPLATFORM node:\${NODE_VERSION}-alpine3.19 AS build
RUN npm ci
FROM build AS test
FROM mcr.microsoft.com/dotnet/aspnet:6.0 \\
  AS runtime
FROM python:3.8-slim-bookworm
FROM scratch
FROM nginx
FROM redis@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
`;
    const cs = parseDockerfile(d, "Dockerfile").components;
    // image components keep the tag as version; derived runtimes without a version have no spec ("~null")
    expect(view(cs)).toEqual([
      "alpine-linux@3.19 D",
      "debian@12 D",
      "dotnet@6.0 D",
      "mcr.microsoft.com/dotnet/aspnet@6.0 D",
      "nginx~latest D",
      "nginx~null D",
      "node@18-alpine3.19 D",
      "nodejs@18 D",
      "python@3.8 D",
      "python@3.8-slim-bookworm D",
      "redis~@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef D",
      "redis~null D",
    ]);
    expect(find(cs, "node")).toMatchObject({ ecosystem: "container", kind: "image" });
    expect(cs.filter((c) => c.name === "nodejs")[0]).toMatchObject({ ecosystem: "runtime", kind: "runtime" });
    expect(cs.find((c) => c.name === "debian")!.kind).toBe("os");
  });

  test("compose: services and variable defaults", () => {
    const y = `services:
  db:
    image: postgres:\${PG_TAG:-13}
  cache:
    image: "redis:7-alpine"
  app:
    build: .
`;
    expect(view(parseCompose(y, "docker-compose.yml").components)).toEqual(["alpine-linux~null D", "postgres@13 D", "postgresql@13 D", "redis@7 D", "redis@7-alpine D"]);
  });

  test("runtime version files", () => {
    expect(view(parseNodeVersionFile("v18.17.1\n", ".nvmrc").components)).toEqual(["nodejs@18.17.1 D"]);
    expect(view(parseNodeVersionFile("lts/hydrogen", ".nvmrc").components)).toEqual(["nodejs@18 D"]);
    expect(view(parseNodeVersionFile("node", ".nvmrc").components)).toEqual(["nodejs~node D"]);
    expect(view(parsePythonVersionFile("3.11.4\n3.10\n", ".python-version").components)).toEqual(["python@3.10 D", "python@3.11.4 D"]);
    expect(view(parseToolVersions("nodejs 20.11.0\npython 3.12.1 3.11.7\njava temurin-17.0.8+7\ngolang 1.21.5\nunknown 1.0\n# x\n", ".tool-versions").components)).toEqual([
      "eclipse-temurin@17.0.8 D",
      "go@1.21.5 D",
      "nodejs@20.11.0 D",
      "python@3.11.7 D",
      "python@3.12.1 D",
    ]);
    expect(view(parseRuntimeTxt("python-3.9.18\n", "runtime.txt").components)).toEqual(["python@3.9.18 D"]);
  });
});

describe("registry", () => {
  test("file names map to parsers", () => {
    const cases: Array<[string, string | null]> = [
      ["package-lock.json", "npm.package-lock"],
      ["a/b/pnpm-lock.yaml", "npm.pnpm-lock"],
      ["requirements-dev.txt", "pypi.requirements"],
      ["requirements/base.txt", "pypi.requirements"],
      ["dev-requirements.txt", "pypi.requirements"],
      ["src/App.csproj", "nuget.project"],
      [".github/workflows/ci.yaml", "actions.workflow"],
      ["sub/.github/workflows/ci.yml", "actions.workflow"],
      ["Dockerfile.prod", "docker.dockerfile"],
      ["api.Dockerfile", "docker.dockerfile"],
      ["docker-compose.override.yml", "docker.compose"],
      ["compose.yaml", "docker.compose"],
      [".node-version", "runtime.nvmrc"],
      ["gradle/libs.versions.toml", "maven.version-catalog"],
      ["README.md", null],
      ["notes.txt", null],
      ["workflows/ci.yml", null],
    ];
    for (const [rel, id] of cases) expect([rel, findParser(rel)?.id ?? null]).toEqual([rel, id]);
  });
});

// Security review 2 (N-02): names in any letter case, and formats that were silent before.
describe("round 2: letter case and new formats", () => {
  test("file names match in any letter case on every system (N-02 a)", () => {
    const cases: Array<[string, string]> = [
      ["Package-Lock.json", "npm.package-lock"],
      ["PACKAGE.JSON", "npm.package-json"],
      ["cargo.lock", "cargo.lock"],
      ["CARGO.TOML", "cargo.toml"],
      ["pipfile.lock", "pypi.pipfile-lock"],
      ["PIPFILE", "pypi.pipfile"],
      ["gemfile.lock", "rubygems.lock"],
      ["directory.packages.props", "nuget.central"],
      ["Go.Mod", "go.mod"],
      ["POM.XML", "maven.pom"],
      ["Build.Gradle.Kts", "maven.build-gradle"],
      ["Composer.Lock", "packagist.lock"],
      ["MIX.LOCK", "hex.lock"],
      ["Requirements.TXT", "pypi.requirements"],
      [".GitHub/Workflows/CI.YML", "actions.workflow"],
      ["DOCKERFILE", "docker.dockerfile"],
      ["Docker-Compose.YML", "docker.compose"],
      ["Deno.Lock", "npm.deno-lock"],
      ["package.resolved", "swift.resolved"],
      ["PODFILE.LOCK", "cocoapods.lock"],
    ];
    for (const [rel, id] of cases) expect([rel, findParser(rel)?.id ?? null]).toEqual([rel, id]);
  });

  test("deno.lock versions 2 to 5: npm packages, jsr packages, direct from the workspace", () => {
    const v2 = JSON.stringify({ version: "2", remote: {}, npm: { specifiers: { "chalk@5": "chalk@5.3.0" }, packages: { "chalk@5.3.0": { integrity: "x", dependencies: {} } } } });
    expect(view(parseDenoLock(v2, "deno.lock").components)).toEqual(["chalk@5.3.0 D"]);
    const v3 = JSON.stringify({
      version: "3",
      packages: {
        specifiers: { "npm:event-stream@3.3.6": "npm:event-stream@3.3.6", "jsr:@std/path@^1": "jsr:@std/path@1.0.0" },
        npm: { "event-stream@3.3.6": { integrity: "x", dependencies: { "flatmap-stream": "flatmap-stream@0.1.1" } }, "flatmap-stream@0.1.1": { integrity: "y" }, "@types/node@20.1.0_undici@5.0.0": { integrity: "z" } },
        jsr: { "@std/path@1.0.0": { integrity: "w" } },
      },
      remote: {},
      workspace: { dependencies: ["npm:event-stream@3.3.6", "jsr:@std/path@^1"] },
    });
    const r3 = parseDenoLock(v3, "deno.lock").components;
    expect(view(r3)).toEqual(["@std/path@1.0.0 D", "@types/node@20.1.0", "event-stream@3.3.6 D", "flatmap-stream@0.1.1"]);
    expect(r3.find((c) => c.name === "@std/path")?.ecosystem).toBe("JSR");
    expect(r3.find((c) => c.name === "event-stream")?.purl).toBe("pkg:npm/event-stream@3.3.6");
    for (const version of ["4", "5"]) {
      const v = JSON.stringify({ version, specifiers: { "npm:event-stream@3.3.6": "3.3.6" }, npm: { "event-stream@3.3.6": { integrity: "x", dependencies: [] } }, jsr: {} });
      expect(view(parseDenoLock(v, "deno.lock").components)).toEqual(["event-stream@3.3.6 D"]);
    }
    expect(() => parseDenoLock(JSON.stringify({ version: "9", npm: {} }), "deno.lock")).toThrow();
  });

  test("Package.resolved v1 and v2: SwiftURL names from repository URLs", () => {
    const v1 = JSON.stringify({ object: { pins: [{ package: "Alamofire", repositoryURL: "https://github.com/Alamofire/Alamofire.git", state: { branch: null, revision: "abc", version: "5.6.4" } }] }, version: 1 });
    expect(view(parsePackageResolved(v1, "Package.resolved").components)).toEqual(["github.com/Alamofire/Alamofire@5.6.4"]);
    const v2 = JSON.stringify({
      pins: [
        { identity: "swift-nio", kind: "remoteSourceControl", location: "https://github.com/apple/swift-nio.git", state: { revision: "a", version: "2.62.0" } },
        { identity: "dev", kind: "remoteSourceControl", location: "git@github.com:org/dev-tool.git", state: { branch: "main", revision: "b" } },
        { identity: "local", kind: "localSourceControl", location: "/tmp/x", state: { revision: "c" } },
      ],
      version: 2,
    });
    const c = parsePackageResolved(v2, "Package.resolved").components;
    expect(view(c)).toEqual(["github.com/apple/swift-nio@2.62.0", "github.com/org/dev-tool~branch:main"]);
    expect(c[0]!.ecosystem).toBe("SwiftURL");
    expect(() => parsePackageResolved('{"version": 9, "pins": []}', "Package.resolved")).toThrow();
  });

  test("Podfile.lock: pods with subspecs folded, direct from DEPENDENCIES", () => {
    const lock = "PODS:\n  - Alamofire (5.6.4)\n  - Firebase/Core (10.0.0):\n    - Firebase/CoreOnly\n  - \"GoogleUtilities/Environment (7.10.0)\"\n\nDEPENDENCIES:\n  - Alamofire (~> 5.6)\n  - Firebase/Core\n\nCOCOAPODS: 1.12.1\n";
    const c = parsePodfileLock(lock, "Podfile.lock").components;
    expect(view(c)).toEqual(["Alamofire@5.6.4 D", "Firebase@10.0.0 D", "GoogleUtilities@7.10.0"]);
    expect(c[0]!.ecosystem).toBe("CocoaPods");
  });

  test("build.gradle: kotlin() modules are read, unknown declarations make the file partial", () => {
    const kts = 'dependencies {\n  implementation(kotlin("stdlib"))\n  implementation(libs.ktor.core)\n  implementation(project(":core"))\n  implementation(projects.shared)\n  testImplementation(platform("org.junit:junit-bom:5.10.0"))\n}\n';
    const ok = parseBuildGradle(kts, "build.gradle.kts");
    expect(view(ok.components)).toContain("org.jetbrains.kotlin:kotlin-stdlib~* D");
    expect(ok.warnings).toEqual([]);
    const odd = parseBuildGradle('def deps = ["g:a:1.0"]\ndependencies {\n  implementation deps\n  api(dependencies.create("x"))\n  implementation "g:b:2.0"\n}\nproject.description = "an api of x"\n', "build.gradle");
    expect(view(odd.components)).toEqual(["g:b@2.0 D"]);
    expect(odd.warnings).toEqual([{ code: "manifest.partial", file: "build.gradle", detail: "declarations:2" }]);
  });
});
