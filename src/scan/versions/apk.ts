// Alpine apk-tools version comparison, ported from apk-tools src/version.c
// (https://gitlab.alpinelinux.org/alpine/apk-tools/-/blob/master/src/version.c,
// https://wiki.alpinelinux.org/wiki/APKBUILD_Reference#pkgver):
// digit{.digit}...{letter}{_suffix{number}}...{~hash}{-rN}.
// Suffixes _alpha _beta _pre _rc sort below the plain version, _cvs _svn _git _hg _p above it.
// Digits after the first part that start with "0" compare as strings (Gentoo rule).

import { cmpNum, cmpStr, inputOk, makeScheme } from "./util.ts";

// Token kinds in the order apk-tools uses them; the order matters for the comparison.
const T = { InitialDigit: 0, Digit: 1, Letter: 2, Suffix: 3, SuffixNo: 4, CommitHash: 5, RevisionNo: 6, End: 7 } as const;

export interface ApkToken {
  t: number;
  /** Raw text of the token (digits, letter, suffix name or hash). */
  v: string;
  /** Suffix rank for suffix tokens. */
  s: number;
}

export type ApkVersion = ApkToken[];

const SUFFIXES = ["alpha", "beta", "pre", "rc", "", "cvs", "svn", "git", "hg", "p"];
const SUFFIX_NONE = 4;

function digitsAt(s: string, i: number): number {
  let j = i;
  while (j < s.length && s.charCodeAt(j) >= 48 && s.charCodeAt(j) <= 57) j++;
  return j;
}

export function parseApk(v: string): ApkVersion | null {
  if (!inputOk(v)) return null;
  const s = v.trim();
  const tokens: ApkToken[] = [];
  let i = digitsAt(s, 0);
  if (i === 0) return null;
  tokens.push({ t: T.InitialDigit, v: s.slice(0, i), s: 0 });
  let last: number = T.InitialDigit;
  while (i < s.length) {
    const c = s[i] as string;
    if (c >= "a" && c <= "z") {
      if (last > T.Digit) return null;
      tokens.push({ t: T.Letter, v: c, s: 0 });
      last = T.Letter;
      i++;
    } else if (c === "." || (c >= "0" && c <= "9")) {
      // "." starts a digit part; a bare number continues a suffix.
      if (c === ".") {
        if (last > T.Digit) return null;
        i++;
      }
      let t: number;
      if (last === T.InitialDigit || last === T.Digit) t = T.Digit;
      else if (last === T.Suffix) t = T.SuffixNo;
      else return null;
      const j = digitsAt(s, i);
      if (j === i) return null;
      tokens.push({ t, v: s.slice(i, j), s: 0 });
      last = t;
      i = j;
    } else if (c === "_") {
      if (last > T.SuffixNo) return null;
      let j = i + 1;
      while (j < s.length && s[j]! >= "a" && s[j]! <= "z") j++;
      const name = s.slice(i + 1, j);
      const rank = name.length > 0 ? SUFFIXES.indexOf(name) : -1;
      if (rank < 0 || rank === SUFFIX_NONE) return null;
      tokens.push({ t: T.Suffix, v: name, s: rank });
      last = T.Suffix;
      i = j;
    } else if (c === "~") {
      if (last >= T.CommitHash) return null;
      let j = i + 1;
      while (j < s.length && /[0-9a-fA-F]/.test(s[j]!)) j++;
      if (j === i + 1) return null;
      tokens.push({ t: T.CommitHash, v: s.slice(i + 1, j), s: 0 });
      last = T.CommitHash;
      i = j;
    } else if (c === "-") {
      if (last >= T.RevisionNo || s[i + 1] !== "r") return null;
      const j = digitsAt(s, i + 2);
      if (j === i + 2) return null;
      tokens.push({ t: T.RevisionNo, v: s.slice(i + 2, j), s: 0 });
      last = T.RevisionNo;
      i = j;
    } else {
      return null;
    }
  }
  tokens.push({ t: T.End, v: "", s: 0 });
  return tokens;
}

function tokenCmp(a: ApkToken, b: ApkToken): number {
  switch (a.t) {
    case T.Digit:
      // Leading zero on either side: raw string comparison.
      if (a.v.startsWith("0") || b.v.startsWith("0")) return cmpStr(a.v, b.v);
      return cmpNum(a.v, b.v);
    case T.InitialDigit:
    case T.SuffixNo:
    case T.RevisionNo:
      return cmpNum(a.v, b.v);
    case T.Letter:
      return cmpStr(a.v, b.v);
    case T.Suffix:
      return a.s - b.s;
    default:
      return cmpStr(a.v, b.v);
  }
}

export function compareApkParsed(a: ApkVersion, b: ApkVersion): number {
  let i = 0;
  // Both lists end with an End token, so the loop stops at the first type mismatch or at End.
  for (; ; i++) {
    const x = a[i] as ApkToken;
    const y = b[i] as ApkToken;
    if (x.t !== y.t || x.t === T.End) break;
    const r = tokenCmp(x, y);
    if (r !== 0) return r;
  }
  const x = a[i] as ApkToken;
  const y = b[i] as ApkToken;
  if (x.t === y.t) return 0;
  // The longer version is greater unless what follows is a pre-release suffix.
  if (x.t === T.Suffix && x.s < SUFFIX_NONE) return -1;
  if (y.t === T.Suffix && y.s < SUFFIX_NONE) return 1;
  return x.t > y.t ? -1 : 1;
}

export const apk = makeScheme("apk", parseApk, compareApkParsed);
