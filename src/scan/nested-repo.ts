// U-08: what a folder holding its own .git entry inside a skipped folder is. Three answers:
//  - "worktree": a linked worktree of the repository being scanned (its .git file points into that repository's
//    .git/worktrees/<name>, and git's own back link there points to this folder), or of any repository when the folder
//    sits in an agent checkout folder (.worktrees/, .claude|.codex|.cursor/worktrees/). Another checkout of the same
//    code: not read, as before.
//  - "submodule": listed in the repository's .gitmodules, or its .git file points into the repository's
//    .git/modules/. Code built together with the repository: its lockfiles and manifests are probed by name.
//  - "vendored": anything else (a .git folder, a .git file pointing elsewhere or nowhere, a link): a foreign
//    repository copied in. Its lockfiles and manifests are read like the deeper probe of vendor/ does.
// Only "worktree" hides a folder, and only with git's two-way link (.git file and back link), so a hand-written .git
// file does not. A gitdir that leaves the local disks is never followed (resolveLocalPath, S-13): it counts as vendored.

import { lstat, readFile } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { assertLocalPath, resolveLocalPath } from "../core/localpath.ts";

export type NestedRepoKind = "worktree" | "submodule" | "vendored";

/** Folders where agent tools put their extra checkouts; a direct child of one is a checkout, never vendored code. */
const AGENT_CHECKOUT = /(^|\/)(\.worktrees|\.(claude|codex|cursor)\/worktrees)\/[^/]+$/;
/** Largest .git file, commondir or gitdir back link read (git writes one line). */
const MAX_POINTER_BYTES = 4096;
/** Largest .gitmodules read. */
const MAX_GITMODULES_BYTES = 1024 * 1024;
/** Most folders walked up from a nested repository to find the repository around it. */
const MAX_UP = 128;

const FOLD = process.platform === "win32" || process.platform === "darwin";
const key = (p: string) => (FOLD ? p.toLowerCase() : p);
const samePath = (a: string, b: string) => key(a) === key(b);
function isInside(child: string, root: string): boolean {
  if (samePath(child, root)) return true;
  const rel = relative(root, child);
  return !!rel && !rel.startsWith("..") && !isAbsolute(rel);
}

interface Repo {
  workTree: string;
  gitDir: string;
  commonDir: string;
  /** Paths of .gitmodules (forward slashes, folded case where the file system folds it). */
  submodules: Set<string>;
}

/** Small text file, or null when it is missing, not a plain file or too big. */
async function readSmall(path: string, max: number): Promise<string | null> {
  try {
    const st = await lstat(path);
    if (!st.isFile() || st.size > max) return null;
    return await readFile(path, "utf8");
  } catch {
    return null;
  }
}

/** Real local path a pointer file names (relative to `base`), or null (missing, not local, unreadable). */
function localTarget(value: string, base: string): string | null {
  const v = value.trim();
  if (!v) return null;
  try {
    return resolveLocalPath(resolve(base, v));
  } catch {
    return null;
  }
}

/**
 * The gitdir a .git file names: `real` when it exists on a local disk (resolved, safe to read), `lexical` when the text
 * is at least a local path (compared only, never opened: a missing .git/modules/<name> still marks a submodule).
 */
async function gitdirOf(dotGit: string): Promise<{ real: string | null; lexical: string | null }> {
  const text = await readSmall(dotGit, MAX_POINTER_BYTES);
  const m = text ? /^gitdir:[ \t]*(.+?)[ \t]*$/m.exec(text) : null;
  if (!m) return { real: null, lexical: null };
  const lexical = resolve(dirname(dotGit), m[1]!.trim());
  try {
    assertLocalPath(lexical);
  } catch {
    return { real: null, lexical: null };
  }
  return { real: localTarget(m[1]!, dirname(dotGit)), lexical };
}

function parseGitmodules(text: string): Set<string> {
  const out = new Set<string>();
  for (const m of text.matchAll(/^[ \t]*path[ \t]*=[ \t]*(.+?)[ \t]*$/gm)) {
    const p = m[1]!.replace(/^"(.*)"$/, "$1").replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/+$/, "");
    if (p) out.add(key(p));
  }
  return out;
}

/** Classifies nested repositories met by one walk; remembers the repositories around them. */
export class NestedRepos {
  private around = new Map<string, Promise<Repo | null>>();

  /** `dirAbs` holds a .git entry; `rel` is its path in the scan (forward slashes). */
  async classify(dirAbs: string, rel: string): Promise<NestedRepoKind> {
    const repo = await this.repoAround(dirname(dirAbs));
    if (repo) {
      const inRepo = relative(repo.workTree, dirAbs).split(sep).join("/");
      if (repo.submodules.has(key(inRepo))) return "submodule";
    }
    const dotGit = join(dirAbs, ".git");
    let st;
    try {
      st = await lstat(dotGit);
    } catch {
      return "vendored";
    }
    if (!st.isFile()) return "vendored";
    const { real: target, lexical } = await gitdirOf(dotGit);
    const named = target ?? lexical;
    if (!named) return "vendored";
    if (repo && (isInside(named, join(repo.commonDir, "modules")) || isInside(named, join(repo.gitDir, "modules")))) return "submodule";
    if (!target) return "vendored";
    // a linked worktree: git keeps a back link to this folder's .git file in <gitdir>/gitdir
    const back = await readSmall(join(target, "gitdir"), MAX_POINTER_BYTES);
    const backTo = back ? localTarget(back.split(/\r?\n/)[0]!, target) : null;
    if (!backTo || !samePath(backTo, resolveReal(dotGit))) return "vendored";
    if (repo && isInside(target, join(repo.commonDir, "worktrees"))) return "worktree";
    return AGENT_CHECKOUT.test(rel) ? "worktree" : "vendored";
  }

  /** The repository whose working tree holds `dir` (nearest .git entry at or above it), or null. */
  private repoAround(dir: string): Promise<Repo | null> {
    const k = key(dir);
    let p = this.around.get(k);
    if (!p) {
      p = this.findRepo(dir);
      this.around.set(k, p);
    }
    return p;
  }

  private async findRepo(start: string): Promise<Repo | null> {
    let dir = start;
    for (let i = 0; i < MAX_UP; i++) {
      const dotGit = join(dir, ".git");
      let st = null;
      try {
        st = await lstat(dotGit);
      } catch {
        // none here
      }
      if (st?.isDirectory() || st?.isFile()) {
        const gitDir = st.isDirectory() ? dotGit : (await gitdirOf(dotGit)).real;
        if (!gitDir) return null;
        const common = await readSmall(join(gitDir, "commondir"), MAX_POINTER_BYTES);
        const commonDir = (common && localTarget(common.split(/\r?\n/)[0]!, gitDir)) || gitDir;
        const modules = await readSmall(join(dir, ".gitmodules"), MAX_GITMODULES_BYTES);
        return { workTree: dir, gitDir, commonDir, submodules: modules ? parseGitmodules(modules) : new Set() };
      }
      const up = dirname(dir);
      if (up === dir) return null;
      dir = up;
    }
    return null;
  }
}

/** Real path of an existing local file (the walk's folders are real already; this only normalises). */
function resolveReal(p: string): string {
  try {
    return resolveLocalPath(p);
  } catch {
    return p;
  }
}
