// Go module versions, golang.org/x/mod/semver semantics (https://pkg.go.dev/golang.org/x/mod/semver,
// https://go.dev/ref/mod#versions): strict SemVer with a "v" prefix (tolerated when missing here),
// shorthands v1 and v1.2 (= v1.0.0, v1.2.0, without prerelease or build), no leading zeros, build metadata
// such as "+incompatible" ignored for ordering. Pseudo-versions are plain prereleases and therefore sort
// below the release they precede and above the previous release.

import { comparePrerelease } from "./semver.ts";
import { cmpNum, inputOk, makeScheme } from "./util.ts";

export interface GoVersion {
  major: string;
  minor: string;
  patch: string;
  prerelease: string[];
  build: string | null;
}

const NUM = "(?:0|[1-9][0-9]*)";
const PRE_IDENT = "(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)";
const BUILD = "[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*";
const RE = new RegExp(`^v?(${NUM})(?:\\.(${NUM})(?:\\.(${NUM})(?:-(${PRE_IDENT}(?:\\.${PRE_IDENT})*))?(?:\\+(${BUILD}))?)?)?$`);

// golang.org/x/mod/module pseudoVersionRE.
const PSEUDO = /^v[0-9]+\.(?:0\.0-|\d+\.\d+-(?:[^+]*\.)?0\.)\d{14}-[A-Za-z0-9]+(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

export function parseGo(v: string): GoVersion | null {
  if (!inputOk(v)) return null;
  const m = RE.exec(v.trim());
  if (!m) return null;
  return {
    major: m[1] as string,
    minor: m[2] ?? "0",
    patch: m[3] ?? "0",
    prerelease: m[4] ? m[4].split(".") : [],
    build: m[5] ?? null,
  };
}

/** True for a Go pseudo-version such as v0.0.0-20191109021931-daa7c04131f5. */
export function isGoPseudoVersion(v: string): boolean {
  if (!inputOk(v)) return false;
  const s = v.trim();
  return PSEUDO.test(s.startsWith("v") ? s : `v${s}`) && parseGo(s) !== null;
}

export function compareGoParsed(a: GoVersion, b: GoVersion): number {
  return cmpNum(a.major, b.major) || cmpNum(a.minor, b.minor) || cmpNum(a.patch, b.patch) || comparePrerelease(a.prerelease, b.prerelease);
}

export const go = makeScheme("go", parseGo, compareGoParsed);
