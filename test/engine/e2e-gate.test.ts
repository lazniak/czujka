// End to end through the real scanner and the real engine (review 2, section 4): hostile repositories from the
// review must give `blocked: true` with the right reason. In-memory database with MAL and GHSA records, fake feeds
// (no network), project folders in the system temp folder, removed afterwards.

import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Bus } from "../../src/core/bus.ts";
import { DEFAULT_SETTINGS, LIMITS } from "../../src/core/config.ts";
import type { Core, EngineModule } from "../../src/core/contracts.ts";
import { openDb, type Db } from "../../src/core/db.ts";
import { createLogger } from "../../src/core/log.ts";
import { resolvePaths } from "../../src/core/paths.ts";
import { createEngine } from "../../src/engine/index.ts";
import { createScanner } from "../../src/scan/index.ts";
import { FakeFeeds, FakePlatform, T0, addAdvisory, range } from "./helpers.ts";

let root: string;
let db: Db;
let feeds: FakeFeeds;
let engine: EngineModule;

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "czujka-e2e-gate-"));
});
afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

function setup() {
  db = openDb({ file: ":memory:" });
  const core: Core = {
    db,
    bus: new Bus(),
    log: createLogger({ stderr: false, level: "error" }),
    paths: resolvePaths(join(root, "home")),
    setting: (k) => DEFAULT_SETTINGS[k] as never,
    now: () => T0,
  };
  feeds = new FakeFeeds();
  feeds.okFeed("npm", T0);
  feeds.okFeed("PyPI", T0);
  engine = createEngine(core, { feeds, scanner: createScanner(core), platform: new FakePlatform() });
  addAdvisory(db, { id: "MAL-2018-1", name: "event-stream", versions: ["3.3.6"], malicious: true, summary: "flatmap-stream payload" });
  addAdvisory(db, { id: "MAL-2026-2", ecosystem: "PyPI", name: "evilpkg", ranges: range("0"), malicious: true });
  addAdvisory(db, { id: "GHSA-35jh-r3h4-6jhm", name: "lodash", ranges: range("0", "4.17.21"), severity: "high", aliases: ["CVE-2021-23337"] });
}
afterEach(() => {
  engine?.stop();
  db?.close();
});

let n = 0;
/** A project folder with the given files (relative path -> content). */
function repo(files: Record<string, string>): string {
  const dir = join(root, `repo${++n}`);
  for (const [rel, body] of Object.entries(files)) {
    const f = join(dir, rel);
    mkdirSync(join(f, ".."), { recursive: true });
    writeFileSync(f, body);
  }
  mkdirSync(dir, { recursive: true });
  return dir;
}

const lock = (deps: Record<string, string>, pad = 0) =>
  JSON.stringify(
    {
      name: "app",
      version: "1.0.0",
      lockfileVersion: 3,
      requires: true,
      packages: {
        "": { name: "app", version: "1.0.0", dependencies: Object.fromEntries(Object.keys(deps).map((k) => [k, "*"])) },
        ...Object.fromEntries(Object.entries(deps).map(([k, v]) => [`node_modules/${k}`, { version: v, resolved: `https://registry.npmjs.org/${k}/-/${k}-${v}.tgz` }])),
      },
      ...(pad ? { padding: "x".repeat(pad) } : {}),
    },
    null,
    2,
  );
const pkgJson = (deps: Record<string, string>) => JSON.stringify({ name: "app", version: "1.0.0", dependencies: deps }, null, 2);

async function scan(dir: string) {
  const p = engine.registerProject({ path: dir }, "mcp:e2e");
  return engine.scanProject(p.id, "mcp:e2e");
}

describe("hostile repositories through the real scanner and engine", () => {
  test("control: a clean lockfile passes", async () => {
    setup();
    const s = await scan(repo({ "package.json": pkgJson({ "left-pad": "1.3.0" }), "package-lock.json": lock({ "left-pad": "1.3.0" }) }));
    expect(s).toMatchObject({ status: "ok", blocked: false, blockReasons: [] });
  });

  test("control: event-stream 3.3.6 in package-lock.json blocks with findings", async () => {
    setup();
    const s = await scan(repo({ "package.json": pkgJson({ "event-stream": "3.3.6" }), "package-lock.json": lock({ "event-stream": "3.3.6" }) }));
    expect(s.blocked).toBe(true);
    expect(s.open.P1).toBe(1);
    expect(s.blockReasons).toContain("findings");
  });

  test(".gitignore with [z-a]: blocked (gitignore.invalid makes the scan incomplete; the lockfile is still read)", async () => {
    setup();
    // .gitignore is read only in a git working tree
    const s = await scan(repo({ ".git/HEAD": "ref: refs/heads/main\n", ".gitignore": "[z-a]\n*a*a*a*a*a*a*a*a*a*a*a*ab\npackage-lock.json\n", "package.json": pkgJson({ "event-stream": "3.3.6" }), "package-lock.json": lock({ "event-stream": "3.3.6" }) }));
    expect(s.blocked).toBe(true);
    expect(s.blockReasons).toEqual(expect.arrayContaining(["findings", "scan.incomplete"]));
    expect(s.warnings.map((w) => w.code)).toContain("gitignore.invalid");
  });

  test("requirements.txt evilpkg>=1.0 (no exact version, MAL on every version): P1, blocked (N-01)", async () => {
    setup();
    const s = await scan(repo({ "requirements.txt": "evilpkg>=1.0\n" }));
    expect(s.blocked).toBe(true);
    expect(s.open.P1).toBe(1);
    expect(s.blockReasons).toContain("findings");
  });

  test("package.json with a malicious dependency and no lockfile: P1, blocked (N-01)", async () => {
    setup();
    const s = await scan(repo({ "package.json": pkgJson({ "event-stream": "^3.3.6" }) }));
    expect(s.blocked).toBe(true);
    expect(s.open.P1).toBeGreaterThanOrEqual(1);
  });

  test("no feed for the ecosystem: partial, data.missing (N-10)", async () => {
    setup();
    feeds.feeds = feeds.feeds.filter((f) => f.id !== "osv:PyPI");
    const s = await scan(repo({ "requirements.txt": "requests==2.31.0\n" }));
    expect(s).toMatchObject({ status: "partial", blocked: true });
    expect(s.blockReasons).toEqual(["data.missing"]);
    expect(s.warnings).toContainEqual({ code: "feed.missing", file: "osv:PyPI", detail: "PyPI" });
  });

  test('blockAt "never" does not open the gate of an incomplete scan', async () => {
    setup();
    const dir = repo({ "package.json": pkgJson({ "left-pad": "1.3.0" }), "package-lock.json": "{ not json" });
    const p = engine.registerProject({ path: dir, guidelines: { blockAt: "never" } }, "panel");
    const s = await engine.scanProject(p.id, "cli");
    expect(s.blocked).toBe(true);
    expect(s.blockReasons).toContain("scan.incomplete");
  });

  test("a lockfile over the size limit is not read: scan.incomplete, blocked (S-08 with a small test limit)", async () => {
    setup();
    const limits = LIMITS as { maxScanFileBytes: number };
    const saved = limits.maxScanFileBytes;
    limits.maxScanFileBytes = 4096;
    try {
      // stands for the 65 MB lockfile of the review: over the limit, so not read
      const s = await scan(repo({ "package.json": JSON.stringify({ name: "app", version: "1.0.0" }), "package-lock.json": lock({ "event-stream": "3.3.6" }, 8192) }));
      expect(s.blocked).toBe(true);
      expect(s.blockReasons).toContain("scan.incomplete");
      expect(s.warnings.map((w) => w.code)).toContain("file.too_large");
    } finally {
      limits.maxScanFileBytes = saved;
    }
  });

  // N-02 (scanner, src/scan): lockfiles the walk used to skip in silence. Fixed by the scanner session.
  test("Package-Lock.json (other letter case) with event-stream: blocked (N-02)", async () => {
    setup();
    const s = await scan(repo({ "Package-Lock.json": lock({ "event-stream": "3.3.6" }) }));
    expect(s.blocked).toBe(true);
  });

  test("lockfile inside vendor/: blocked (N-02)", async () => {
    setup();
    const s = await scan(repo({ "vendor/app/package.json": pkgJson({ "event-stream": "3.3.6" }), "vendor/app/package-lock.json": lock({ "event-stream": "3.3.6" }) }));
    expect(s.blocked).toBe(true);
  });

  test("an unsupported lockfile format (bun.lockb): blocked (N-02)", async () => {
    setup();
    const s = await scan(repo({ "bun.lockb": "\u0000binary lockfile" }));
    expect(s.blocked).toBe(true);
  });
});
