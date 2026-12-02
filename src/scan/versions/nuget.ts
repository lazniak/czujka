// NuGetVersion (https://learn.microsoft.com/en-us/nuget/concepts/package-versioning):
// 1 to 4 numeric parts (missing parts are 0, so 1.0 == 1.0.0 == 1.0.0.0), leading zeros read by value,
// release labels compared per SemVer 2.0 but case-insensitively, build metadata ignored.
// Legacy 4-part versions with a release label ("1.0.0.1-beta") are accepted.

import { comparePrerelease } from "./semver.ts";
import { cmpNum, inputOk, makeScheme } from "./util.ts";

export interface NuGetVersion {
  /** Always 4 parts: major, minor, patch, revision. */
  parts: [string, string, string, string];
  release: string[];
  metadata: string | null;
}

const IDENTS = "[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*";
const RE = new RegExp(`^(\\d+)(?:\\.(\\d+))?(?:\\.(\\d+))?(?:\\.(\\d+))?(?:-(${IDENTS}))?(?:\\+(${IDENTS}))?$`);

export function parseNuGet(v: string): NuGetVersion | null {
  if (!inputOk(v)) return null;
  const m = RE.exec(v.trim());
  if (!m) return null;
  return {
    parts: [m[1] ?? "0", m[2] ?? "0", m[3] ?? "0", m[4] ?? "0"],
    release: m[5] ? m[5].split(".") : [],
    metadata: m[6] ?? null,
  };
}

export function compareNuGetParsed(a: NuGetVersion, b: NuGetVersion): number {
  for (let i = 0; i < 4; i++) {
    const r = cmpNum(a.parts[i] as string, b.parts[i] as string);
    if (r !== 0) return r;
  }
  return comparePrerelease(a.release, b.release, true);
}

export const nuget = makeScheme("nuget", parseNuGet, compareNuGetParsed);
