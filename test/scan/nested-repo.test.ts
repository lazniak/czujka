// U-08, the rest after review 5: a folder with its own .git inside a skipped folder. Real repositories made with git
// in a temporary folder (git init, git worktree add, git submodule add), with git's own configuration isolated from
// the user's (an empty global file, no system file). A linked worktree of the scanned repository (also an agent's in
// .claude/worktrees or .worktrees) is not read; a submodule is probed by name; a foreign repository copied into
// vendor/ is read like the deeper probe; a hand-written .git file is never enough to hide a lockfile.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { ScanResult } from "../../src/core/types.ts";
import { isIncomplete, scanPath } from "../../src/scan/index.ts";
import { MAX_NESTED_REPO_PROBES } from "../../src/scan/walk.ts";

let base: string;
let env: Record<string, string>;
beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), "czujka-nested-"));
  const cfg = join(base, "gitconfig");
  writeFileSync(cfg, "");
  env = {
    ...(process.env as Record<string, string>),
    GIT_CONFIG_GLOBAL: cfg,
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_AUTHOR_NAME: "t",
    GIT_AUTHOR_EMAIL: "t@example.invalid",
    GIT_COMMITTER_NAME: "t",
    GIT_COMMITTER_EMAIL: "t@example.invalid",
  };
});
afterAll(() => {
  rmSync(base, { recursive: true, force: true });
}, 120_000);

function git(cwd: string, ...args: string[]): void {
  const r = Bun.spawnSync(["git", ...args], { cwd, env, stdout: "pipe", stderr: "pipe" });
  if (r.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr.toString()}`);
}

let n = 0;
function write(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const p = join(root, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
  }
}
/** A git repository with `files` committed on main. */
function repo(files: Record<string, string>): string {
  const root = join(base, `r${n++}`);
  mkdirSync(root, { recursive: true });
  write(root, files);
  git(root, "init", "-q", "-b", "main");
  git(root, "add", "-A");
  git(root, "commit", "-q", "-m", "init");
  return root;
}

const codes = (r: ScanResult) => r.warnings.map((w) => `${w.code}${w.file ? " " + w.file : ""}${w.detail ? " " + w.detail : ""}`);
const MALICIOUS_LOCK = JSON.stringify({
  name: "x",
  lockfileVersion: 3,
  packages: { "": { name: "x", dependencies: { "event-stream": "3.3.6" } }, "node_modules/event-stream": { version: "3.3.6" } },
});
const hasEventStream = (r: ScanResult) => r.components.some((c) => c.ecosystem === "npm" && c.name === "event-stream");
const PKG = { "package.json": JSON.stringify({ dependencies: { lodash: "4.17.21" } }), ".gitignore": ".worktrees/\n.claude/worktrees/\n" };

describe("U-08: worktrees of the scanned repository are not read", () => {
  test("git worktree add in vendor/lib, .worktrees/feature and .claude/worktrees/agent-1: informational only", async () => {
    const root = repo(PKG);
    for (const [path, branch] of [
      ["vendor/lib", "lib"],
      [".worktrees/feature", "feature"],
      [".claude/worktrees/agent-1", "agent-1"],
    ] as const) {
      git(root, "worktree", "add", "-q", "-b", branch, path);
      // an old branch in a checkout can hold anything: it is this repository's own code, not a dependency
      write(join(root, path), { "package-lock.json": MALICIOUS_LOCK });
    }
    write(root, { ".claude/settings.json": "{}" });
    const r = await scanPath(root);
    expect(codes(r).sort()).toEqual([
      "scan.nested_repo .claude/worktrees/agent-1 worktree",
      "scan.nested_repo .worktrees/feature worktree",
      "scan.nested_repo vendor/lib worktree",
    ]);
    expect(isIncomplete(r)).toBe(false);
    expect(hasEventStream(r)).toBe(false);
  });

  test("a worktree with relative paths (worktree.useRelativePaths) is recognised too", async () => {
    const root = repo(PKG);
    git(root, "-c", "worktree.useRelativePaths=true", "worktree", "add", "-q", "-b", "rel", ".claude/worktrees/rel");
    write(join(root, ".claude/worktrees/rel"), { "package-lock.json": MALICIOUS_LOCK });
    const r = await scanPath(root);
    expect(codes(r)).toEqual(["scan.nested_repo .claude/worktrees/rel worktree"]);
    expect(hasEventStream(r)).toBe(false);
  });

  test("scanning from inside a worktree (the scan root's .git is a file): its own nested worktrees are still known", async () => {
    const main = repo(PKG);
    git(main, "worktree", "add", "-q", "-b", "outer", join(base, `outer${n}`));
    const outer = join(base, `outer${n}`);
    git(outer, "worktree", "add", "-q", "-b", "inner", ".claude/worktrees/inner");
    write(join(outer, ".claude/worktrees/inner"), { "package-lock.json": MALICIOUS_LOCK });
    const r = await scanPath(outer);
    expect(codes(r)).toEqual(["scan.nested_repo .claude/worktrees/inner worktree"]);
    expect(hasEventStream(r)).toBe(false);
  });
});

describe("U-08: a .git entry no longer hides a lockfile", () => {
  test("a hand-written .git file pointing into this repository's .git/worktrees (no back link): read", async () => {
    const root = repo(PKG);
    write(root, { "vendor/lib/.git": "gitdir: ../../.git/worktrees/lib\n", "vendor/lib/package-lock.json": MALICIOUS_LOCK });
    const r = await scanPath(root);
    expect(codes(r)).toEqual(["scan.nested_repo vendor/lib vendored"]);
    expect(hasEventStream(r)).toBe(true);
  });

  test("a .git file borrowing a real worktree's gitdir (the back link names another folder): read", async () => {
    const root = repo(PKG);
    git(root, "worktree", "add", "-q", "-b", "real", ".worktrees/real");
    write(root, { "vendor/lib/.git": `gitdir: ${join(root, ".git", "worktrees", "real")}\n`, "vendor/lib/package-lock.json": MALICIOUS_LOCK });
    const r = await scanPath(root);
    expect(codes(r).sort()).toEqual(["scan.nested_repo .worktrees/real worktree", "scan.nested_repo vendor/lib vendored"]);
    expect(hasEventStream(r)).toBe(true);
  });

  test("a foreign repository vendored in (its own .git folder): read with the deeper probe", async () => {
    const root = repo(PKG);
    const lib = join(root, "vendor", "lib");
    mkdirSync(lib, { recursive: true });
    git(lib, "init", "-q", "-b", "main");
    write(lib, { "a/b/c/d/package-lock.json": MALICIOUS_LOCK, "nginx.conf": "server { listen 80; }\n" });
    const r = await scanPath(root);
    expect(codes(r)).toEqual(["scan.nested_repo vendor/lib vendored"]);
    expect(r.files).toContain("vendor/lib/a/b/c/d/package-lock.json");
    // lockfiles and manifests only: the vendored repository's own deployment files are not this project's
    expect(r.files).not.toContain("vendor/lib/nginx.conf");
    expect(hasEventStream(r)).toBe(true);
    expect(isIncomplete(r)).toBe(false);
  });

  test("a linked worktree of another repository in vendor/: read (only agent checkout folders accept those)", async () => {
    const other = repo({ "README.md": "x\n" });
    const root = repo(PKG);
    git(other, "worktree", "add", "-q", "-b", "w", join(root, "vendor", "w"));
    git(other, "worktree", "add", "-q", "-b", "a", join(root, ".claude", "worktrees", "a"));
    write(join(root, "vendor/w"), { "package-lock.json": MALICIOUS_LOCK });
    write(join(root, ".claude/worktrees/a"), { "yarn.lock": "" });
    const r = await scanPath(root);
    expect(codes(r).sort()).toEqual(["scan.nested_repo .claude/worktrees/a worktree", "scan.nested_repo vendor/w vendored"]);
    expect(hasEventStream(r)).toBe(true);
  });

  test("a gitdir on a share is never followed: vendored", async () => {
    const root = repo(PKG);
    write(root, { "vendor/lib/.git": "gitdir: //127.0.0.1/c$/x/.git/worktrees/lib\n", "vendor/lib/package-lock.json": MALICIOUS_LOCK });
    const r = await scanPath(root);
    expect(codes(r)).toEqual(["scan.nested_repo vendor/lib vendored"]);
    expect(hasEventStream(r)).toBe(true);
  });

  test(`more than ${MAX_NESTED_REPO_PROBES} nested repositories: the rest is said out loud (incomplete)`, async () => {
    const files: Record<string, string> = { ...PKG };
    for (let i = 0; i <= MAX_NESTED_REPO_PROBES; i++) files[`vendor/r${String(i).padStart(2, "0")}/.git/HEAD`] = "ref: refs/heads/main\n";
    const root = repo(PKG);
    write(root, files);
    const r = await scanPath(root);
    expect(codes(r).filter((c) => c.startsWith("scan.skipped_dir_not_probed"))).toEqual([`scan.skipped_dir_not_probed vendor/r${MAX_NESTED_REPO_PROBES} repos:${MAX_NESTED_REPO_PROBES}`]);
    expect(isIncomplete(r)).toBe(true);
  });
});

describe("U-08: submodules are probed by name", () => {
  test("git submodule add into vendor/: lockfiles read, configuration files not", async () => {
    const lib = repo({ "package-lock.json": MALICIOUS_LOCK, "nginx.conf": "server { listen 80; }\n" });
    const root = repo(PKG);
    git(root, "-c", "protocol.file.allow=always", "submodule", "add", "-q", lib, "vendor/sub");
    const r = await scanPath(root);
    expect(codes(r)).toEqual(["scan.nested_repo vendor/sub submodule"]);
    expect(r.files).toContain("vendor/sub/package-lock.json");
    expect(r.files).not.toContain("vendor/sub/nginx.conf");
    expect(hasEventStream(r)).toBe(true);
  });

  test("a folder named in .gitmodules with its own .git folder (old layout) is a submodule", async () => {
    const root = repo({ ...PKG, ".gitmodules": '[submodule "old"]\n\tpath = vendor/old\n\turl = https://example.invalid/old.git\n' });
    const old = join(root, "vendor", "old");
    mkdirSync(old, { recursive: true });
    git(old, "init", "-q", "-b", "main");
    write(old, { "package-lock.json": MALICIOUS_LOCK });
    const r = await scanPath(root);
    expect(codes(r)).toEqual(["scan.nested_repo vendor/old submodule"]);
    expect(hasEventStream(r)).toBe(true);
  });
});
