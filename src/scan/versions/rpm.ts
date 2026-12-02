// RPM versions: rpmvercmp from rpm 4.15+ (https://github.com/rpm-software-management/rpm/blob/master/rpmio/rpmvercmp.cc)
// on [epoch:]version[-release]. "~" sorts before anything (pre-releases), "^" after the base version but before
// any further segment (post-release snapshots), a numeric segment beats an alphabetic one, leading zeros are
// ignored, other characters only separate segments.
// EVR: epoch (missing = 0), then version, then release; a missing release sorts below any release, which keeps
// the order total (rpm itself skips the release when either side lacks one; OSV tooling does the same as here).

import { cmpNum, cmpStr, inputOk, makeScheme } from "./util.ts";

export interface RpmVersion {
  epoch: string;
  version: string;
  release: string;
}

export function parseRpm(v: string): RpmVersion | null {
  if (!inputOk(v)) return null;
  const s = v.trim();
  let epoch = "0";
  let rest = s;
  const m = /^([0-9]*):/.exec(s);
  if (m) {
    epoch = m[1] || "0";
    rest = s.slice(m[0].length);
  }
  const hyphen = rest.lastIndexOf("-");
  const version = hyphen >= 0 ? rest.slice(0, hyphen) : rest;
  const release = hyphen >= 0 ? rest.slice(hyphen + 1) : "";
  if (version.length === 0 || (hyphen >= 0 && release.length === 0)) return null;
  // Printable ASCII without whitespace and without the dependency operators.
  const ok = /^[\x21-\x7e]+$/;
  if (!ok.test(version) || /[<>=:]/.test(version)) return null;
  if (release.length > 0 && (!ok.test(release) || /[<>=:]/.test(release))) return null;
  return { epoch, version, release };
}

const isDigit = (c: number): boolean => c >= 48 && c <= 57;
const isAlpha = (c: number): boolean => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
const isAlnum = (c: number): boolean => isDigit(c) || isAlpha(c);
const TILDE = 126;
const CARET = 94;

/** rpmvercmp(). */
export function rpmvercmp(a: string, b: string): number {
  if (a === b) return 0;
  let i = 0;
  let j = 0;
  const at = (s: string, k: number): number => (k < s.length ? s.charCodeAt(k) : 0);
  while (i < a.length || j < b.length) {
    while (i < a.length && !isAlnum(at(a, i)) && at(a, i) !== TILDE && at(a, i) !== CARET) i++;
    while (j < b.length && !isAlnum(at(b, j)) && at(b, j) !== TILDE && at(b, j) !== CARET) j++;

    // Tilde sorts before everything else.
    if (at(a, i) === TILDE || at(b, j) === TILDE) {
      if (at(a, i) !== TILDE) return 1;
      if (at(b, j) !== TILDE) return -1;
      i++;
      j++;
      continue;
    }
    // Caret: like tilde, except that the base version (string ended) is lower.
    if (at(a, i) === CARET || at(b, j) === CARET) {
      if (i >= a.length) return -1;
      if (j >= b.length) return 1;
      if (at(a, i) !== CARET) return 1;
      if (at(b, j) !== CARET) return -1;
      i++;
      j++;
      continue;
    }
    if (!(i < a.length && j < b.length)) break;

    let si = i;
    let sj = j;
    const isnum = isDigit(at(a, i));
    if (isnum) {
      while (si < a.length && isDigit(at(a, si))) si++;
      while (sj < b.length && isDigit(at(b, sj))) sj++;
    } else {
      while (si < a.length && isAlpha(at(a, si))) si++;
      while (sj < b.length && isAlpha(at(b, sj))) sj++;
    }
    // Segments of different types: numeric is newer.
    if (sj === j) return isnum ? 1 : -1;
    const x = a.slice(i, si);
    const y = b.slice(j, sj);
    const r = isnum ? cmpNum(x, y) : cmpStr(x, y);
    if (r !== 0) return r;
    i = si;
    j = sj;
  }
  if (i >= a.length && j >= b.length) return 0;
  return i >= a.length ? -1 : 1;
}

export function compareRpmParsed(a: RpmVersion, b: RpmVersion): number {
  return cmpNum(a.epoch, b.epoch) || rpmvercmp(a.version, b.version) || rpmvercmp(a.release, b.release);
}

export const rpm = makeScheme("rpm", parseRpm, compareRpmParsed);
