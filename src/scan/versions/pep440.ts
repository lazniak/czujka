// PEP 440 (https://peps.python.org/pep-0440/) as implemented by packaging.version:
// the same regular expression, normalisation and comparison key (_cmpkey).
// Ordering inside one release: X.devN < X.aN < X.bN < X.rcN < X < X.postN, with ".devN" also on pre and post
// releases; epochs dominate; trailing zeros of the release are insignificant; local versions sort after the
// public version they label.

import { cmpNum, cmpStr, inputOk, isDigits, makeScheme } from "./util.ts";

export interface Pep440Version {
  epoch: string;
  release: string[];
  /** Normalised pre-release: a, b or rc with its number. */
  pre: { l: "a" | "b" | "rc"; n: string } | null;
  post: string | null;
  dev: string | null;
  /** Local segments, lower case, split on . - _ */
  local: string[] | null;
}

// packaging.version.VERSION_PATTERN, applied to the lower-cased, trimmed input.
const RE = new RegExp(
  "^v?" +
    "(?:(?<epoch>[0-9]+)!)?" +
    "(?<release>[0-9]+(?:\\.[0-9]+)*)" +
    "(?<pre>[-_.]?(?<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?<pre_n>[0-9]+)?)?" +
    "(?<post>(?:-(?<post_n1>[0-9]+))|(?:[-_.]?(?<post_l>post|rev|r)[-_.]?(?<post_n2>[0-9]+)?))?" +
    "(?<dev>[-_.]?(?<dev_l>dev)[-_.]?(?<dev_n>[0-9]+)?)?" +
    "(?:\\+(?<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?$",
);

const PRE: Record<string, "a" | "b" | "rc"> = { a: "a", alpha: "a", b: "b", beta: "b", c: "rc", rc: "rc", pre: "rc", preview: "rc" };

export function parsePep440(v: string): Pep440Version | null {
  if (!inputOk(v)) return null;
  // Python's str.strip() + re.IGNORECASE; non-ASCII never matches.
  const s = v.trim().toLowerCase();
  if (!/^[\x21-\x7e]+$/.test(s)) return null;
  const g = RE.exec(s)?.groups;
  if (!g || g.release === undefined) return null;
  const preL = g.pre_l;
  return {
    epoch: g.epoch ?? "0",
    release: g.release.split("."),
    pre: preL !== undefined ? { l: PRE[preL] ?? "rc", n: g.pre_n ?? "0" } : null,
    post: g.post !== undefined ? (g.post_n1 ?? g.post_n2 ?? "0") : null,
    dev: g.dev !== undefined ? (g.dev_n ?? "0") : null,
    local: g.local !== undefined ? g.local.split(/[-_.]/) : null,
  };
}

function cmpRelease(a: string[], b: string[]): number {
  // Equivalent to comparing with trailing zeros stripped.
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const r = cmpNum(a[i] ?? "0", b[i] ?? "0");
    if (r !== 0) return r;
  }
  return 0;
}

/** Rank of an optional key: -Infinity, value, +Infinity. */
function rank(present: boolean, missingRank: -1 | 1): number {
  return present ? 0 : missingRank;
}

function cmpLocal(a: string[], b: string[]): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = a[i] as string;
    const y = b[i] as string;
    const xn = isDigits(x);
    const yn = isDigits(y);
    let r: number;
    if (xn && yn) r = cmpNum(x, y);
    else if (xn) r = 1; // numeric segments sort after alphanumeric ones
    else if (yn) r = -1;
    else r = cmpStr(x, y); // already lower case
    if (r !== 0) return r;
  }
  return a.length - b.length;
}

export function comparePep440Parsed(a: Pep440Version, b: Pep440Version): number {
  let r = cmpNum(a.epoch, b.epoch) || cmpRelease(a.release, b.release);
  if (r !== 0) return r;

  // Pre: a dev release with neither pre nor post sorts before all pre-releases (-Inf); a final release after (+Inf).
  const preRank = (x: Pep440Version): number => (x.pre ? 0 : x.post === null && x.dev !== null ? -1 : 1);
  r = preRank(a) - preRank(b);
  if (r !== 0) return r;
  if (a.pre && b.pre) {
    r = cmpStr(a.pre.l, b.pre.l) || cmpNum(a.pre.n, b.pre.n);
    if (r !== 0) return r;
  }

  // Post: missing is -Inf.
  r = rank(a.post !== null, -1) - rank(b.post !== null, -1);
  if (r !== 0) return r;
  if (a.post !== null && b.post !== null) {
    r = cmpNum(a.post, b.post);
    if (r !== 0) return r;
  }

  // Dev: missing is +Inf.
  r = rank(a.dev !== null, 1) - rank(b.dev !== null, 1);
  if (r !== 0) return r;
  if (a.dev !== null && b.dev !== null) {
    r = cmpNum(a.dev, b.dev);
    if (r !== 0) return r;
  }

  // Local: missing is -Inf.
  r = rank(a.local !== null, -1) - rank(b.local !== null, -1);
  if (r !== 0) return r;
  return a.local && b.local ? cmpLocal(a.local, b.local) : 0;
}

export const pep440 = makeScheme("pep440", parsePep440, comparePep440Parsed);
