// Scans off the main thread (TASKS "Skan w osobnym wątku", U-22) and the check/use race on scan reads (S-13, U-16).
// createScanner().scanPath and checkConfig run in a Bun Worker (src/scan/offthread.ts, src/scan/worker.ts); the
// in-thread scanPath is the reference they must match.
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { LIMITS } from "../../src/core/config.ts";
import { resolveLocalPath } from "../../src/core/localpath.ts";
import { CzujkaError, type ScanResult } from "../../src/core/types.ts";
import { checkConfigFile, createScanner, offThreadStatus, scanOffThread, scanPath, setWorkerUrlForTest, workerUrl } from "../../src/scan/index.ts";
import { loadFactor, maxLoopBlock } from "../timing.ts";

const win = process.platform === "win32";
let base: string;
beforeAll(() => {
  base = resolveLocalPath(mkdtempSync(join(tmpdir(), "czujka-worker-")));
});
afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});
afterEach(() => setWorkerUrlForTest(null));

function tree(name: string, files: Record<string, string>): string {
  const root = join(base, name);
  mkdirSync(root, { recursive: true });
  for (const [rel, content] of Object.entries(files)) {
    const p = join(root, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
  }
  return root;
}

interface Captured {
  warns: Array<{ msg: string; data: unknown }>;
  events: unknown[][];
}

function fakeCore(c: Captured = { warns: [], events: [] }) {
  const log = {
    debug() {},
    info() {},
    warn(msg: string, data?: unknown) {
      c.warns.push({ msg, data });
    },
    error() {},
    child() {
      return log;
    },
  };
  return { log, db: { run: (_sql: string, params: unknown[]) => (c.events.push(params), { lastInsertRowid: 1 }) } } as never;
}

const withoutTime = (r: ScanResult) => ({ ...r, durationMs: 0 });

async function codeOf(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof CzujkaError) return e.code;
    throw e;
  }
  return "no-error";
}

async function liveWorkersGone(): Promise<boolean> {
  for (let i = 0; i < 100 && offThreadStatus().live > 0; i++) await Bun.sleep(20);
  return offThreadStatus().live === 0;
}

const FIXTURE = {
  "package.json": JSON.stringify({ name: "app", dependencies: { lodash: "^4.17.0", left: "^1.0.0" }, devDependencies: { jest: "^29.0.0" } }),
  "package-lock.json": JSON.stringify({ lockfileVersion: 1, dependencies: { lodash: { version: "4.17.20" }, jest: { version: "29.7.0", dev: true } } }),
  "api/requirements.txt": "flask==0.12\nrequests>=2.0\n-r missing.txt\n",
  "api/pyproject.toml": '[project]\nname = "api"\ndependencies = ["django==3.2.0"]\n',
  "svc/Cargo.lock": 'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.100"\n',
  "web/pnpm-lock.yaml": "lockfileVersion: '6.0'\n\npackages:\n\n  /express@4.17.1:\n    resolution: {integrity: sha512-x}\n    dev: false\n",
  "deploy/docker-compose.yml": "services:\n  web:\n    image: nginx:latest\n    privileged: true\n",
  "deploy/Dockerfile": "FROM node:latest\nRUN curl -sL https://x.example/i.sh | bash\n",
  ".github/workflows/ci.yml": "on: pull_request_target\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v2\n",
  "vendor/lib/package-lock.json": JSON.stringify({ lockfileVersion: 1, dependencies: { "event-stream": { version: "3.3.6" } } }),
  "broken/package-lock.json": "{ not json",
};

describe("scans run in a worker", () => {
  test("the worker URL is the source file next to the scanner, or scan/worker.ts inside a compiled binary", () => {
    expect(workerUrl()).toBe(pathToFileURL(join(import.meta.dir, "..", "..", "src", "scan", "worker.ts")).href);
    expect(workerUrl("file:///B:/%7EBUN/root/czujka-windows-x64.exe")).toBe("file:///B:/%7EBUN/root/scan/worker.ts");
    expect(workerUrl("file:///$bunfs/root/czujka-linux-x64")).toBe("file:///$bunfs/root/scan/worker.ts");
  });

  test("results are identical to the in-thread scan (components, hits, warnings, files, folders)", async () => {
    const root = tree("same", FIXTURE);
    const s = createScanner(fakeCore());
    const opts = { exclude: ["docs/**"], disabledRules: ["docker.curl_pipe_shell"] };
    const inThread = await scanPath(root, opts);
    const inWorker = await s.scanPath(root, opts);
    expect(offThreadStatus().last).toBe("worker");
    expect(withoutTime(inWorker)).toEqual(withoutTime(inThread));
    expect(inWorker.components.length).toBeGreaterThan(5);
    expect(inWorker.configHits.length).toBeGreaterThan(0);
    expect(inWorker.warnings.map((w) => w.code)).toContain("manifest.parse_failed");
    // checkConfig: path and content variants
    const file = join(root, "deploy", "docker-compose.yml");
    expect(await s.checkConfig(file)).toEqual(await checkConfigFile(file));
    const content = "services:\n  x:\n    image: redis\n    network_mode: host\n";
    expect(await s.checkConfig("docker-compose.yml", content)).toEqual(await checkConfigFile("docker-compose.yml", content));
  });

  test("errors about the root keep their codes", async () => {
    const s = createScanner(fakeCore());
    expect(await codeOf(s.scanPath(join(base, "no-such-folder")))).toBe("scan.path_missing");
    expect(await codeOf(s.scanPath(win ? "\\\\host\\share\\repo" : "//host/share/repo"))).toBe("path.not_local");
    expect(await codeOf(s.checkConfig(join(base, "no-such-file.yml")))).toBe("scan.path_missing");
  });

  test("progress comes back from the worker: walk first, then files up to the last one", async () => {
    const files: Record<string, string> = {};
    for (let i = 0; i < 60; i++) files[`p${i}/requirements.txt`] = `pkg${i}==1.0\n`;
    const root = tree("progress", files);
    const seen: Array<[string, number, number | null]> = [];
    await createScanner(fakeCore()).scanPath(root, { onProgress: (phase, done, total) => seen.push([phase, done, total]) });
    expect(seen[0]).toEqual(["walk", 0, null]);
    const last = seen.at(-1)!;
    expect(last[0]).toBe("files");
    expect(last[1]).toBe((last[2] ?? 0) - 1);
    for (let i = 1; i < seen.length; i++) if (seen[i]![0] === seen[i - 1]![0]) expect(seen[i]![1]).toBeGreaterThanOrEqual(seen[i - 1]![1]);
  });

  test("the daemon's limits hold inside the worker", async () => {
    const root = tree("limits", { "package-lock.json": JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: "1.0.0" } }, pad: "x".repeat(8000) }) });
    const limits = LIMITS as { maxScanFileBytes: number };
    const saved = limits.maxScanFileBytes;
    limits.maxScanFileBytes = 4096;
    try {
      const r = await createScanner(fakeCore()).scanPath(root);
      expect(r.warnings.map((w) => w.code)).toContain("file.too_large");
    } finally {
      limits.maxScanFileBytes = saved;
    }
  });

  test("a big synchronous parse does not block the main event loop", async () => {
    // a pnpm lockfile whose YAML parse takes a few hundred milliseconds on one thread (U-22)
    let y = "lockfileVersion: '6.0'\n\npackages:\n\n";
    for (let i = 0; i < 10_000; i++) y += `  /pkg-${i}@1.0.${i}:\n    resolution: {integrity: sha512-${"a".repeat(80)}}\n    dependencies:\n      dep-a: 1.0.0\n      dep-b: 2.0.0\n    dev: false\n\n`;
    const root = tree("big-yaml", { "pnpm-lock.yaml": y });
    const s = createScanner(fakeCore());
    let viaWorker: ScanResult | null = null;
    let inThread: ScanResult | null = null;
    const w = await maxLoopBlock(async () => {
      viaWorker = await s.scanPath(root);
    });
    const t = await maxLoopBlock(async () => {
      inThread = await scanPath(root);
    });
    const factor = loadFactor();
    console.log(`[perf] main loop block: worker ${w.blockMs.toFixed(0)} ms, in-thread ${t.blockMs.toFixed(0)} ms (load x${factor.toFixed(1)})`);
    expect(withoutTime(viaWorker!)).toEqual(withoutTime(inThread!));
    expect(viaWorker!.components.length).toBeGreaterThanOrEqual(10_000);
    expect(w.blockMs).toBeLessThan(t.blockMs);
    expect(w.blockMs).toBeLessThan(100 * factor);
  }, 120_000);

  test("cancellation terminates the worker: scan.aborted, no worker left", async () => {
    const files: Record<string, string> = {};
    for (let i = 0; i < 300; i++) files[`m${i}/Dockerfile`] = "FROM node:latest\n" + "ENV A=1\n".repeat(3000);
    const root = tree("abort", files);
    const ac = new AbortController();
    const p = createScanner(fakeCore()).scanPath(root, {
      signal: ac.signal,
      onProgress: (phase, done) => {
        if (phase === "files" && done > 0) ac.abort();
      },
    });
    expect(await codeOf(p)).toBe("scan.aborted");
    expect(await liveWorkersGone()).toBe(true);
    // an already aborted signal never starts one
    expect(await codeOf(createScanner(fakeCore()).scanPath(root, { signal: ac.signal }))).toBe("scan.aborted");
  }, 60_000);

  test("a worker stuck past the time limit is terminated: scan.timeout", async () => {
    const root = tree("stuck", { "requirements.txt": "a==1\n" });
    setWorkerUrlForTest(pathToFileURL(join(import.meta.dir, "fixtures", "stuck-worker.ts")).href);
    const t0 = performance.now();
    expect(await codeOf(scanOffThread(root, { timeoutMs: 100 }, { killGraceMs: 200 }))).toBe("scan.timeout");
    expect(performance.now() - t0).toBeLessThan(10_000);
    expect(await liveWorkersGone()).toBe(true);
  }, 30_000);

  test("a worker that crashes after it started fails the job (scan.worker_failed), it is not rerun on the main thread", async () => {
    const root = tree("crash", { "requirements.txt": "a==1\n" });
    setWorkerUrlForTest(pathToFileURL(join(import.meta.dir, "fixtures", "crash-worker.ts")).href);
    const c: Captured = { warns: [], events: [] };
    expect(await codeOf(createScanner(fakeCore(c)).scanPath(root))).toBe("scan.worker_failed");
    expect(c.events).toEqual([]);
  });

  test("no worker can start: the scan runs on the calling thread, the event is logged once", async () => {
    const root = tree("fallback", FIXTURE);
    setWorkerUrlForTest(pathToFileURL(join(base, "no-such-worker.ts")).href);
    const c: Captured = { warns: [], events: [] };
    const s = createScanner(fakeCore(c));
    const r = await s.scanPath(root);
    expect(offThreadStatus()).toMatchObject({ last: "thread", reason: "load_error" });
    expect(withoutTime(r)).toEqual(withoutTime(await scanPath(root)));
    await s.scanPath(root);
    expect(await s.checkConfig(join(root, "deploy", "docker-compose.yml"))).toEqual(await checkConfigFile(join(root, "deploy", "docker-compose.yml")));
    expect(c.warns.filter((w) => w.msg === "scan.worker_unavailable").length).toBe(3);
    expect(c.events.length).toBe(1);
    expect(c.events[0]).toContain("scan.worker_unavailable");
    setWorkerUrlForTest(null);
    await s.scanPath(root);
    expect(offThreadStatus().last).toBe("worker");
  });
});

describe("check, then use (S-13, U-16)", () => {
  /** A folder link: a junction on Windows (no admin rights needed), a symbolic link elsewhere. */
  const dirLink = (target: string, at: string) => symlinkSync(target, at, win ? "junction" : "dir");

  test("a folder swapped for a link after the walk listed it: its lockfile is not read from the other place", async () => {
    const root = tree("swap", {
      "package.json": JSON.stringify({ name: "app" }),
      "sub/package-lock.json": JSON.stringify({ lockfileVersion: 1, dependencies: { "left-pad": { version: "1.3.0" } } }),
    });
    const outside = tree("swap-outside", { "package-lock.json": JSON.stringify({ lockfileVersion: 1, dependencies: { "event-stream": { version: "3.3.6" } } }) });
    let swapped = false;
    const r = await scanPath(root, {
      onProgress: (phase) => {
        // before the first file is read: sub/ becomes a link to a folder outside the project
        if (phase !== "files" || swapped) return;
        swapped = true;
        renameSync(join(root, "sub"), join(root, "sub-old"));
        dirLink(outside, join(root, "sub"));
      },
    });
    expect(swapped).toBe(true);
    expect(r.components.map((c) => c.name)).not.toContain("event-stream");
    expect(r.warnings).toContainEqual({ code: "manifest.unreadable", file: "sub/package-lock.json", detail: "path_changed" });
  });

  test("the project root is held for the whole scan (Windows): it cannot be renamed until the scan ends", async () => {
    if (!win) return;
    const files: Record<string, string> = {};
    for (let i = 0; i < 40; i++) files[`p${i}/requirements.txt`] = `pkg${i}==1.0\n`;
    const root = tree("pinned", files);
    let refused = null as boolean | null;
    await createScanner(fakeCore()).scanPath(root, {
      onProgress: (phase) => {
        if (phase !== "files" || refused !== null) return;
        try {
          renameSync(root, `${root}-moved`);
          renameSync(`${root}-moved`, root);
          refused = false;
        } catch {
          refused = true;
        }
      },
    });
    expect(refused).toBe(true);
    renameSync(root, `${root}-moved`); // free again once the scan is over
  });
});
