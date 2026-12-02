// Version helpers for upgrade advice (N-17): which versions are pre-releases, and the major component.
// Conservative on purpose: a release wrongly read as a pre-release is skipped as an upgrade target (the next
// release is offered), a pre-release wrongly read as a release would be advised to everyone.

import type { ScannerModule, VersionScheme } from "../core/contracts.ts";
import { resolveEcosystem, type SchemeId } from "../core/ecosystems.ts";

/** Words that mark a pre-release in any scheme (Maven qualifiers, Composer stabilities, apk suffixes, …). */
const WORDS = /(?:^|[^a-z])(alpha|beta|rc|dev|pre|preview|snapshot|milestone|nightly|canary)(?![a-z])/i;
/** SemVer, Go, NuGet, Hex, Pub, crates.io: anything after "-" in the version core is a pre-release ("1.0.0-0" too). */
const SEMVER_PRE = /^v?\d+(?:\.\d+)*-[0-9A-Za-z]/;
/** PEP 440: aN, bN, cN, rcN, alpha, beta, pre, preview, .devN (not .postN). */
const PEP440_PRE = /^v?(?:\d+!)?\d+(?:\.\d+)*(?:[-_.]?(?:a|alpha|b|beta|c|rc|pre|preview)[-_.]?\d*|.*[-_.]?dev[-_.]?\d*)/i;
/** Maven: -SNAPSHOT, -M1, -RC1, .RC1, -alpha-2, .Beta1, -CR1, -ea (Final, GA, RELEASE, SP1, jre, android are releases). */
const MAVEN_PRE = /(?:^|[.\-_\d])(?:alpha|beta|a|b|milestone|m|rc|cr|snapshot|ea|preview|pre|dev|nightly|canary)[.\-_]?\d*(?=$|[.\-_])/i;
/** Composer: dev-*, *-dev, -alpha/-beta/-RC (-patch and -pl are stable). */
const PACKAGIST_PRE = /^dev-|(?:^|[.\-_\d])(?:dev|alpha|a|beta|b|rc)[.\-_]?\d*(?:$|[.\-_])/i;

/** Uses scheme.isPrerelease when the scanner provides one (it may in a later version). */
type MaybePre = VersionScheme & { isPrerelease?: (v: string) => boolean };

function schemeIdOf(scanner: ScannerModule | null, ecosystem: string): { id: SchemeId | null; scheme: MaybePre | null } {
  let scheme: MaybePre | null = null;
  try {
    scheme = scanner ? (scanner.scheme(ecosystem) as MaybePre) : null;
  } catch {
    scheme = null;
  }
  return { id: scheme?.id ?? resolveEcosystem(ecosystem)?.scheme ?? null, scheme };
}

/**
 * True when the version is a pre-release in the ecosystem's scheme: alpha, beta, rc, dev, pre, snapshot,
 * milestone, nightly, canary, SemVer "-x" (also "-0"), PEP 440 a/b/rc/.dev, Maven -SNAPSHOT/-M1/-RC1, dpkg/rpm "~".
 */
export function looksPrerelease(ecosystem: string, version: string, scanner: ScannerModule | null = null): boolean {
  const v = version.trim();
  if (!v) return false;
  const { id, scheme } = schemeIdOf(scanner, ecosystem);
  if (scheme && typeof scheme.isPrerelease === "function") {
    try {
      if (scheme.isPrerelease(v)) return true;
    } catch {
      // fall back to the patterns below
    }
  }
  if (WORDS.test(v)) return true;
  switch (id) {
    case "semver":
    case "go":
    case "nuget":
      // build metadata (+...) is not a pre-release
      return SEMVER_PRE.test(v.split("+")[0]!);
    case "pep440":
      return PEP440_PRE.test(v.split("+")[0]!);
    case "maven":
      return MAVEN_PRE.test(v);
    case "packagist":
      return PACKAGIST_PRE.test(v);
    case "rubygems":
      // RubyGems: any letter makes a pre-release
      return /[a-z]/i.test(v);
    case "dpkg":
    case "rpm":
      return v.includes("~");
    case "apk":
      return /_(?:alpha|beta|pre|rc)\d*/i.test(v);
    default:
      // generic (Hackage, CRAN: "1.2-3" is a release there): only the words above
      return false;
  }
}

/** Major version number, epoch ignored ("1:2.3" and "1!2.3" -> 2); null when the version does not start with a number. */
export function majorOf(version: string): number | null {
  const v = version
    .trim()
    .replace(/^v(?=\d)/i, "")
    .replace(/^\d+[:!]/, "");
  const m = /^(\d+)/.exec(v);
  return m ? Number(m[1]) : null;
}

/** True when going from `from` to `to` crosses a major version (1.x -> 2.x). Unknown majors: false. */
export function crossesMajor(from: string | null, to: string | null): boolean {
  if (!from || !to) return false;
  const a = majorOf(from);
  const b = majorOf(to);
  return a !== null && b !== null && b > a;
}
