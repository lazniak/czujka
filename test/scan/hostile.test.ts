// A hostile repository must never crash the scanner, never hide a lockfile and never stall the daemon
// (security review docs/research/przeglad-bezpieczenstwa-1.md: S-01, S-07, S-08, S-13).
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { CzujkaError } from "../../src/core/types.ts";
import { INCOMPLETE_WARNING_CODES, isIncomplete } from "../../src/scan/index.ts";
import { checkConfigFile, scanPath } from "../../src/scan/scan.ts";
import { findParser } from "../../src/scan/parsers/index.ts";
import { runRules } from "../../src/scan/rules/index.ts";
import { maxLoopBlock } from "../timing.ts";

let base: string;
beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), "czujka-hostile-"));
});
afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});

function tree(name: string, files: Record<string, string | Uint8Array>): string {
  const root = join(base, name);
  mkdirSync(root, { recursive: true });
  for (const [rel, content] of Object.entries(files)) {
    const p = join(root, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
  }
  return root;
}

/** A valid npm v3 lockfile with event-stream@3.3.6 (the known malicious release). */
const MALICIOUS_LOCK = JSON.stringify({
  name: "x",
  lockfileVersion: 3,
  packages: { "": { name: "x", dependencies: { "event-stream": "3.3.6" } }, "node_modules/event-stream": { version: "3.3.6" } },
});

const codes = (r: { warnings: { code: string }[] }) => r.warnings.map((w) => w.code);

async function rejectsWith(p: Promise<unknown>, code: string): Promise<void> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(CzujkaError);
    expect((e as CzujkaError).code).toBe(code);
    return;
  }
  throw new Error(`expected ${code}`);
}

describe("hostile repository (S-01)", () => {
  test("every file attacks another parser; scanPath ends with warnings and still reads the good lockfile", async () => {
    const binary = new Uint8Array(4096);
    for (let i = 0; i < binary.length; i++) binary[i] = (i * 151 + 7) & 0xff;
    const root = tree("hostile", {
      ".git/HEAD": "ref: refs/heads/main\n",
      ".gitignore": "[z-a]\npackage-lock.json\n*a*a*a*a*a*a*a*a*a*a*a*ab\n[[:nope:]]\n",
      "package-lock.json": MALICIOUS_LOCK,
      "a/package-lock.json": '{"packages": 5}',
      "b/package-lock.json": '{"lockfileVersion": 3, "packages": {"node_modules/x": {"version": "1.0',
      "c/pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n" + Array.from({ length: 3000 }, (_, i) => " ".repeat(i + 2) + "a:").join("\n"),
      "d/Cargo.toml": '[package]\nname = "x\nversion = "1.0.0"\n[dependencies]\nserde = "1',
      "e/pom.xml":
        '<?xml version="1.0"?><!DOCTYPE p [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]><project>' +
        "<x>".repeat(10_000) + "&c;" + "</x>".repeat(10_000) + "</project>",
      "f/go.mod": binary,
      "g/yarn.lock": "# yarn lockfile v1\n\n" + '"a@^1":\n  version "' + "\\".repeat(5000),
      "h/requirements.txt": "-r h/requirements.txt\n" + "x".repeat(100_000) + "\n",
      "i/build.gradle": "/*a".repeat(30_000),
      "j/docker-compose.yml": " \n".repeat(40_000),
      "k/composer.lock": '{"packages": [null, 5, "x", {"name": 7}]}',
      ["l/" + "a".repeat(200) + "/.env"]: "SECRET_TOKEN=abc\n",
    });
    // names with control and bidi characters (NTFS refuses some: those are just skipped)
    for (const name of ["ctl\u0001.txt", "del\u007f-package.json", "rtl\u202e.json", "zw\u200b/requirements.txt", "nl\nname.txt"]) {
      try {
        mkdirSync(dirname(join(root, name)), { recursive: true });
        writeFileSync(join(root, name), "x==1\n");
      } catch {
        // not allowed on this file system
      }
    }
    const t0 = performance.now();
    const r = await scanPath(root);
    const ms = performance.now() - t0;
    expect(ms).toBeLessThan(15_000);
    // the good lockfile is read although .gitignore lists it and has a pattern that does not compile
    expect(r.components.some((c) => c.ecosystem === "npm" && c.name === "event-stream" && c.version === "3.3.6")).toBe(true);
    expect(r.warnings).toContainEqual({ code: "gitignore.invalid", file: ".gitignore", detail: "1:range_order" });
    expect(r.warnings).toContainEqual({ code: "gitignore.invalid", file: ".gitignore", detail: "4:class_name" });
    const failed = r.warnings.filter((w) => w.code === "manifest.parse_failed").map((w) => w.file);
    expect(failed).toContain("b/package-lock.json");
    expect(failed).toContain("d/Cargo.toml");
    expect(failed).toContain("e/pom.xml");
    expect(isIncomplete(r)).toBe(true);
  }, 30_000);

  test("a .gitignore that lists package-lock.json does not hide a malicious package", async () => {
    const root = tree("ignored-lock", {
      ".git/HEAD": "ref: refs/heads/main\n",
      ".gitignore": "package-lock.json\nnode_modules/\n*.lock\n",
      "package-lock.json": MALICIOUS_LOCK,
    });
    const r = await scanPath(root);
    expect(r.files).toContain("package-lock.json");
    expect(r.components.find((c) => c.name === "event-stream")).toMatchObject({ version: "3.3.6" });
    expect(isIncomplete(r)).toBe(false);
  });
});

describe("incomplete scans are said out loud (S-08)", () => {
  test("INCOMPLETE_WARNING_CODES and isIncomplete", () => {
    for (const c of ["file.too_large", "manifest.parse_failed", "scan.limit_files", "scan.limit_depth", "gitignore.invalid", "scan.timeout", "manifest.include_missing", "manifest.include_too_deep", "rule.crashed"]) {
      expect(INCOMPLETE_WARNING_CODES.has(c)).toBe(true);
    }
    // informational: a separate repository, another index, a skipped link
    for (const c of ["lockfile.missing", "scan.nested_repo", "manifest.custom_registry", "scan.reparse_point"]) expect(INCOMPLETE_WARNING_CODES.has(c)).toBe(false);
    expect(isIncomplete({ warnings: [] })).toBe(false);
    expect(isIncomplete({ warnings: [{ code: "lockfile.missing" }] })).toBe(false);
    expect(isIncomplete({ warnings: [{ code: "manifest.parse_failed", file: "x" }] })).toBe(true);
    expect(isIncomplete(null)).toBe(true);
  });

  test("a broken lockfile makes the scan incomplete", async () => {
    const r = await scanPath(tree("broken-lock", { "package-lock.json": "{ not json" }));
    expect(codes(r)).toContain("manifest.parse_failed");
    expect(isIncomplete(r)).toBe(true);
  });

  test("the time limit ends the scan with scan.timeout, not an exception", async () => {
    const files: Record<string, string> = {};
    for (let i = 0; i < 200; i++) files[`p${i}/requirements.txt`] = `pkg${i}==1.0\n`;
    const root = tree("timeout", files);
    const r = await scanPath(root, { timeoutMs: 1 });
    expect(codes(r)).toContain("scan.timeout");
    expect(isIncomplete(r)).toBe(true);
  });

  test("the scan gives the event loop back while it works", async () => {
    const files: Record<string, string> = {};
    for (let i = 0; i < 400; i++) files[`m${i}/Dockerfile`] = "FROM node:latest\nRUN curl -sL https://x.example/i.sh | bash\n" + "ENV A=1\n".repeat(2000);
    const root = tree("yield", files);
    // Load independent: a gap counts as a block only when the process also spent that much CPU time in it
    // (see test/timing.ts), so being descheduled on a busy machine is not mistaken for a long synchronous block.
    const { blockMs, wallGapMs } = await maxLoopBlock(() => scanPath(root));
    console.log(`[perf] longest event loop block ${blockMs.toFixed(0)} ms (longest wall gap ${wallGapMs.toFixed(0)} ms)`);
    expect(blockMs).toBeLessThan(250);
  }, 300_000);

  test("abort still throws scan.aborted", async () => {
    const ac = new AbortController();
    ac.abort();
    await rejectsWith(scanPath(tree("abort2", { "requirements.txt": "a==1\n" }), { signal: ac.signal }), "scan.aborted");
  });
});

// Security review 2 (N-02): the cases that gave "ok", zero warnings and PASS. Each one must give the malicious
// component or an incomplete scan, never silence. End-to-end through the engine is wired separately.
describe("round 2: lockfiles the scanner did not see (N-02)", () => {
  const MAL_CRATE = '[[package]]\nname = "evil-crate"\nversion = "6.6.6"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n';
  const hasEventStream = (r: { components: { ecosystem: string; name: string; version: string | null }[] }) =>
    r.components.some((c) => c.ecosystem === "npm" && c.name === "event-stream" && c.version === "3.3.6");

  const cases: Array<[string, Record<string, string | Uint8Array>]> = [
    ["Package-Lock.json", { "Package-Lock.json": MALICIOUS_LOCK }],
    ["PACKAGE-LOCK.JSON in a subfolder", { "app/PACKAGE-LOCK.JSON": MALICIOUS_LOCK }],
    ["deno.lock", { "deno.lock": JSON.stringify({ version: "4", specifiers: { "npm:event-stream@3.3.6": "3.3.6" }, npm: { "event-stream@3.3.6": { integrity: "x" } } }) }],
    ["bun.lockb", { "bun.lockb": new Uint8Array([0x23, 0x21, 0x00, 0x01, 0xff, 0xfe]) }],
    ["setup.py", { "setup.py": "from setuptools import setup\nsetup(install_requires=['event-stream'])\n" }],
  ];
  for (const dir of ["vendor", "build", "deps", "dist", "obj", "target", "coverage", "_build", ".next", ".cache", ".tox", ".yarn", "graphify-out"]) {
    cases.push([`${dir}/package-lock.json`, { [`${dir}/package-lock.json`]: MALICIOUS_LOCK }]);
    cases.push([`${dir}/app/sub/package-lock.json (level 3)`, { [`${dir}/app/sub/package-lock.json`]: MALICIOUS_LOCK }]);
  }
  for (const [name, files] of cases) {
    test(`${name}: event-stream@3.3.6 or an incomplete scan`, async () => {
      const r = await scanPath(tree(`r2-${name.replace(/[^\w.-]+/g, "_")}`, files));
      expect(hasEventStream(r) || isIncomplete(r)).toBe(true);
    });
  }

  test("cargo.lock in lower case gives the crate", async () => {
    const r = await scanPath(tree("r2-cargo", { "cargo.lock": MAL_CRATE, "Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n' }));
    expect(r.components.find((c) => c.name === "evil-crate")).toMatchObject({ ecosystem: "crates.io", version: "6.6.6" });
  });

  test("two lockfiles that differ only in letter case are both read (case-sensitive file systems)", async () => {
    const root = tree("r2-twins", { "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/left-pad": { version: "1.3.0" } } }) });
    let twins = false;
    try {
      writeFileSync(join(root, "Package-Lock.json"), MALICIOUS_LOCK, { flag: "wx" });
      twins = true;
    } catch {
      // NTFS and APFS: one name, nothing to test
    }
    if (!twins) return;
    const r = await scanPath(root);
    expect(hasEventStream(r)).toBe(true);
    expect(r.components.some((c) => c.name === "left-pad")).toBe(true);
  });

  test("installed dependencies and VCS data stay skipped, without a warning", async () => {
    const r = await scanPath(
      tree("r2-always", {
        "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: {} }),
        "node_modules/x/package-lock.json": MALICIOUS_LOCK,
        ".git/x/package-lock.json": MALICIOUS_LOCK,
        // round 4 (U-08): no file switches the probe off; packages of a virtual environment live in site-packages
        ".venv/pyvenv.cfg": "home = /usr/bin\n",
        ".venv/lib/python3.12/site-packages/x/package-lock.json": MALICIOUS_LOCK,
        "bower_components/x/package-lock.json": MALICIOUS_LOCK,
        "dist/node_modules/x/package-lock.json": MALICIOUS_LOCK,
      }),
    );
    expect(hasEventStream(r)).toBe(false);
    expect(isIncomplete(r)).toBe(false);
  });

  test("a skipped folder too big to probe makes the scan incomplete", async () => {
    const files: Record<string, string> = { "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: {} }) };
    for (let i = 0; i < 2100; i++) files[`dist/chunk-${i}.js`] = "";
    const r = await scanPath(tree("r2-bigdist", files));
    expect(r.warnings).toContainEqual({ code: "scan.skipped_dir_not_probed", file: "dist", detail: "entries:2000" });
    expect(isIncomplete(r)).toBe(true);
  }, 60_000);

  // Round 3 (T-05): vendor/ next to go.mod or composer.json is filled by the package manager from the lockfile next to
  // it and is not listed at all (one rule for every package-manager folder); a manifest that points into it is read.
  test("vendor/ of Go and Composer: not listed; a workspace pointing into it is read", async () => {
    const r = await scanPath(
      tree("r2-vendor", {
        "composer.json": '{"require": {"monolog/monolog": "^3.0"}}',
        "composer.lock": '{"packages": [{"name": "monolog/monolog", "version": "3.5.0"}], "packages-dev": []}',
        "vendor/autoload.php": "<?php\n",
        "vendor/composer/installed.json": '{"packages": [{"name": "monolog/monolog", "version": "3.5.0"}]}',
        "vendor/monolog/monolog/composer.json": '{"require": {"psr/log": "^2.0 || ^3.0"}, "require-dev": {"phpunit/phpunit": "^10"}}',
        "vendor/app/package-lock.json": MALICIOUS_LOCK,
        "package.json": JSON.stringify({ private: true, workspaces: ["vendor/app"] }),
        "vendor/app/package.json": JSON.stringify({ dependencies: { "event-stream": "3.3.6" } }),
      }),
    );
    expect(hasEventStream(r)).toBe(true);
    expect(r.files).toContain("vendor/app/package.json");
    expect(r.components.some((c) => c.name === "phpunit/phpunit" || c.name === "psr/log")).toBe(false);
    expect(r.files).not.toContain("vendor/composer/installed.json");
    const go = await scanPath(tree("r2-govendor", { "go.mod": "module x\n\ngo 1.22\n\nrequire github.com/a/b v1.0.0\n", "vendor/modules.txt": "# github.com/a/b v1.0.0\n", "vendor/github.com/a/b/go.mod": "module github.com/a/b\n\nrequire github.com/c/d v9.9.9\n" }));
    expect(go.components.map((c) => c.name)).not.toContain("github.com/c/d");
    expect(isIncomplete(go)).toBe(false);
  });

  test("cargo vendor: a crate marked by .cargo-checksum.json is not a separate project; a path crate with a lock is read", async () => {
    const r = await scanPath(
      tree("r2-cargo-vendor", {
        "Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n',
        "Cargo.lock": '[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
        "vendor/serde/.cargo-checksum.json": '{"files": {}, "package": "x"}',
        "vendor/serde/Cargo.toml": '[package]\nname = "serde"\nversion = "1.0.200"\n[dev-dependencies]\nserde_derive = "^1"\n',
        "vendor/own/Cargo.lock": MAL_CRATE,
      }),
    );
    expect(r.components.some((c) => c.name === "serde_derive")).toBe(false);
    expect(r.components.find((c) => c.name === "evil-crate")).toMatchObject({ version: "6.6.6" });
  });

  // Round 4 (U-08): deps/ next to mix.exs is probed like any skipped folder, except the package folders mix.lock names
  // (deps/plug); a package.json pointing into it ("file:../deps/phoenix", as Phoenix projects do) is read there.
  test("Mix deps/: packages named in mix.lock are not listed, anything else is", async () => {
    const r = await scanPath(
      tree("r2-mix", {
        "mix.exs": "defmodule X.MixProject do\n  defp deps, do: [{:plug, \"~> 1.14\"}]\nend\n",
        "mix.lock": '%{\n  "plug": {:hex, :plug, "1.14.0", "x", [:mix], [], "hexpm", "y"},\n}\n',
        "deps/plug/mix.lock": '%{\n  "evil": {:hex, :evil, "0.0.1", "x", [:mix], [], "hexpm", "y"},\n}\n',
        "deps/package-lock.json": MALICIOUS_LOCK,
        "assets/package.json": JSON.stringify({ dependencies: { phoenix: "file:../deps/phoenix" } }),
        "deps/phoenix/package.json": JSON.stringify({ name: "phoenix", dependencies: { "event-stream": "3.3.6" } }),
      }),
    );
    expect(r.components.some((c) => c.name === "evil")).toBe(false);
    expect(r.files).toContain("deps/package-lock.json");
    expect(r.files).toContain("deps/phoenix/package.json");
    // deps/package-lock.json is the lock group of deps/phoenix now, so the component comes from it
    expect(hasEventStream(r)).toBe(true);
    expect(r.files).not.toContain("deps/plug/mix.lock");
    expect(isIncomplete(r)).toBe(false);
  });
});

describe("local paths only (S-13)", () => {
  // Refused before the file system is touched: a share on an unreachable host would take seconds to time out,
  // these return in a few milliseconds with path.not_local (path.not_found or scan.path_missing would mean an access).
  const remote = ["\\\\czujka-test-host.invalid\\share\\repo", "//czujka-test-host.invalid/share/repo", "\\\\?\\C:\\Windows", "\\\\.\\C:\\Windows", "\\\\?\\UNC\\host\\share"];
  for (const p of remote) {
    test(`scanPath refuses ${p}`, async () => {
      const t = performance.now();
      await rejectsWith(scanPath(p), "path.not_local");
      expect(performance.now() - t).toBeLessThan(200);
    });
  }
  test("checkConfig refuses network and device paths", async () => {
    await rejectsWith(checkConfigFile("\\\\czujka-test-host.invalid\\share\\docker-compose.yml"), "path.not_local");
    await rejectsWith(checkConfigFile("//czujka-test-host.invalid/share/Dockerfile"), "path.not_local");
    if (process.platform === "win32") {
      await rejectsWith(checkConfigFile(join(base, "nul")), "path.not_local");
      await rejectsWith(checkConfigFile(join(base, "x.yml:stream")), "path.not_local");
    }
    // content given: nothing is read, the name is only a label
    expect(await checkConfigFile("\\\\host\\share\\Dockerfile", "FROM ubuntu\n")).toBeArray();
  });
});

describe("regular expressions on hostile content (S-07)", () => {
  const inputs: [string, string][] = [
    ["build.gradle", "/*a".repeat(40_000)],
    ["build.gradle", "implementation" + " ".repeat(100_000) + "x"],
    ["build.gradle", "implementation" + "\n".repeat(100_000) + "x"],
    ["docker-compose.yml", " \n".repeat(50_000)],
    ["docker-compose.yml", "- ".repeat(50_000)],
    ["pnpm-lock.yaml", "  - ".repeat(25_000)],
    ["pnpm-lock.yaml", "a: [\n" + ("x".repeat(3000) + ",\n").repeat(1000)],
    ["pubspec.lock", "a: '\n" + ("x".repeat(3000) + "\n").repeat(1000)],
    ["bun.lock", "[1,],".repeat(25_000)],
    ["package.json", '{"a":[' + "[1,],".repeat(25_000) + "1]}"],
    ["requirements.txt", "a".repeat(100_000) + "\u2028"],
    [".env", ("A".repeat(3999) + "\n").repeat(30)],
    [".env", "x=" + "a".repeat(100_000)],
    ["Dockerfile", "RUN " + "a ".repeat(50_000)],
    ["nginx.conf", "add_header " + '"'.repeat(100_000)],
    ["main.tf", 'resource "' + "a".repeat(100_000)],
    ["config.yaml", "password: " + "${".repeat(50_000)],
    [".github/workflows/ci.yml", "run: ${{ github.event." + "a.".repeat(50_000)],
  ];
  for (const [name, content] of inputs) {
    test(`${name}: ${JSON.stringify(content.slice(0, 24))}… (${content.length} chars) under 1 s`, () => {
      const def = findParser(name);
      const t = performance.now();
      if (def) {
        try {
          def.parse(content, name, { read: () => null });
        } catch {
          // a parse error is fine, only time matters
        }
      }
      runRules(name, content, { context: { isGitIgnored: () => false } });
      expect(performance.now() - t).toBeLessThan(1000);
    });
  }
});
