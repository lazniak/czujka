// Version schemes by id and by ecosystem. Every scheme: parse (null when invalid), compare (throws
// CzujkaError "version.unparsable" on invalid input), valid. Inputs longer than 256 characters are invalid.

import type { VersionScheme } from "../../core/contracts.ts";
import { resolveEcosystem, type SchemeId } from "../../core/ecosystems.ts";
import { apk } from "./apk.ts";
import { dpkg } from "./dpkg.ts";
import { generic } from "./generic.ts";
import { go } from "./go.ts";
import { maven } from "./maven.ts";
import { nuget } from "./nuget.ts";
import { packagist } from "./packagist.ts";
import { pep440 } from "./pep440.ts";
import { rpm } from "./rpm.ts";
import { rubygems } from "./rubygems.ts";
import { semver } from "./semver.ts";

export { apk, parseApk } from "./apk.ts";
export { dpkg, parseDpkg, verrevcmp } from "./dpkg.ts";
export { generic, parseGeneric } from "./generic.ts";
export { go, isGoPseudoVersion, parseGo } from "./go.ts";
export { maven, parseMaven } from "./maven.ts";
export { nuget, parseNuGet } from "./nuget.ts";
export { packagist, parsePackagist } from "./packagist.ts";
export { parsePep440, pep440 } from "./pep440.ts";
export { parseRpm, rpm, rpmvercmp } from "./rpm.ts";
export { parseRubyGems, rubygems } from "./rubygems.ts";
export { parseSemver, semver } from "./semver.ts";
export { MAX_VERSION_LENGTH } from "./util.ts";

export const SCHEMES: Readonly<Record<SchemeId, VersionScheme>> = Object.freeze({
  semver,
  pep440,
  maven,
  rubygems,
  packagist,
  nuget,
  go,
  dpkg,
  apk,
  rpm,
  generic,
});

export function getScheme(id: SchemeId): VersionScheme {
  return SCHEMES[id] ?? generic;
}

/** Scheme of an ecosystem in any spelling resolveEcosystem accepts ("PyPI", "pip", "Debian:12"); generic otherwise. */
export function schemeForEcosystem(ecosystem: string): VersionScheme {
  const id = resolveEcosystem(ecosystem)?.scheme;
  return id ? SCHEMES[id] : generic;
}

/** Ascending copy of versions; strings the scheme cannot parse are dropped. Stable for equal versions. */
export function sortVersions(scheme: VersionScheme, versions: string[]): string[] {
  return versions.filter((v) => scheme.valid(v)).sort((a, b) => scheme.compare(a, b));
}
