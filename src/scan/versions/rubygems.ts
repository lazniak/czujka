// Gem::Version (https://github.com/rubygems/rubygems/blob/master/lib/rubygems/version.rb):
// "-" becomes ".pre.", the version is split into numeric and letter segments, a letter anywhere makes it a
// prerelease, trailing zero segments are ignored, and strings sort before numbers.
// RubyGems reads an empty string as "0"; here it is rejected.

import { cmpNum, cmpStr, inputOk, isDigits, makeScheme } from "./util.ts";

export interface RubyGemsVersion {
  version: string;
  prerelease: boolean;
  /** Canonical segments: digit strings (numbers) or letter strings. */
  segments: string[];
}

// Gem::Version::ANCHORED_VERSION_PATTERN (the atomic group is equivalent to a plain one here).
const RE = /^[0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

function partition(ver: string): string[] {
  return ver.match(/\d+|[a-z]+/gi) ?? [];
}

export function parseRubyGems(v: string): RubyGemsVersion | null {
  if (!inputOk(v)) return null;
  const s = v.trim();
  if (!RE.test(s)) return null;
  const version = s.replaceAll("-", ".pre.");
  const prerelease = /[a-zA-Z]/.test(version);
  // canonical_segments: drop trailing 0 segments (anchored on a dot or a letter) and, for prereleases,
  // zero segments right before the first letter.
  let canonical = version.replace(/(?<=[a-zA-Z.])[.0]+$/, "");
  if (prerelease) canonical = canonical.replace(/(?<=\.|^)[0.]+(?=[a-zA-Z])/, "");
  return { version, prerelease, segments: partition(canonical) };
}

const isZero = (s: string): boolean => /^0+$/.test(s);

export function compareRubyGemsParsed(a: RubyGemsVersion, b: RubyGemsVersion): number {
  if (a.version === b.version) return 0;
  const l = a.segments;
  const r = b.segments;
  const limit = Math.min(l.length, r.length);
  for (let i = 0; i < limit; i++) {
    const x = l[i] as string;
    const y = r[i] as string;
    const xn = isDigits(x);
    const yn = isDigits(y);
    if (xn && yn) {
      const c = cmpNum(x, y);
      if (c !== 0) return c;
      continue;
    }
    if (!xn && yn) return -1;
    if (xn && !yn) return 1;
    const c = cmpStr(x, y);
    if (c !== 0) return c;
  }
  // Leftover segments: a string means prerelease (lower), a non-zero number means higher.
  if (l.length < r.length) {
    for (let i = limit; i < r.length; i++) {
      const y = r[i] as string;
      if (!isDigits(y)) return 1;
      if (!isZero(y)) return -1;
    }
  } else {
    for (let i = limit; i < l.length; i++) {
      const x = l[i] as string;
      if (!isDigits(x)) return -1;
      if (!isZero(x)) return 1;
    }
  }
  return 0;
}

export const rubygems = makeScheme("rubygems", parseRubyGems, compareRubyGemsParsed);
