// SemVer 2.0.0 precedence (https://semver.org/#spec-item-11), parsed leniently:
// leading "v"/"V"/"=" and surrounding whitespace are ignored, 1 to 3 numeric parts are accepted
// (missing parts are 0, so "v4" == "4.0.0", as GitHub Actions refs use), leading zeros are read
// by numeric value. Build metadata is kept but never affects ordering.
// Used for npm, crates.io, Hex, Pub, GitHub Actions, SwiftURL and Bitnami.

import { cmpNum, cmpStr, inputOk, isDigits, makeScheme } from "./util.ts";

export interface SemverVersion {
  major: string;
  minor: string;
  patch: string;
  /** Dot-separated prerelease identifiers, empty for a release. */
  prerelease: string[];
  build: string[];
}

const IDENTS = "[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*";
const RE = new RegExp(`^(\\d+)(?:\\.(\\d+))?(?:\\.(\\d+))?(?:-(${IDENTS}))?(?:\\+(${IDENTS}))?$`);

export function parseSemver(v: string): SemverVersion | null {
  if (!inputOk(v)) return null;
  const s = v.trim().replace(/^=?\s*[vV]?\s*/, "");
  const m = RE.exec(s);
  if (!m) return null;
  return {
    major: m[1] ?? "0",
    minor: m[2] ?? "0",
    patch: m[3] ?? "0",
    prerelease: m[4] ? m[4].split(".") : [],
    build: m[5] ? m[5].split(".") : [],
  };
}

/** SemVer 2.0.0 prerelease precedence, shared with the Go scheme. */
export function comparePrerelease(a: readonly string[], b: readonly string[], ignoreCase = false): number {
  // A release (no prerelease) has higher precedence than any prerelease.
  if (a.length === 0 || b.length === 0) return a.length === b.length ? 0 : a.length === 0 ? 1 : -1;
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = a[i] as string;
    const y = b[i] as string;
    const xn = isDigits(x);
    const yn = isDigits(y);
    let r: number;
    if (xn && yn) r = cmpNum(x, y);
    else if (xn) r = -1; // numeric identifiers have lower precedence than alphanumeric ones
    else if (yn) r = 1;
    else r = ignoreCase ? cmpStr(x.toLowerCase(), y.toLowerCase()) : cmpStr(x, y);
    if (r !== 0) return r;
  }
  return a.length - b.length;
}

export function compareSemverParsed(a: SemverVersion, b: SemverVersion): number {
  return cmpNum(a.major, b.major) || cmpNum(a.minor, b.minor) || cmpNum(a.patch, b.patch) || comparePrerelease(a.prerelease, b.prerelease);
}

export const semver = makeScheme("semver", parseSemver, compareSemverParsed);
