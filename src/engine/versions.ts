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

/**
 * How many leading release numbers name a maintained release line, per scheme. SemVer (npm, crates.io, Hex, Pub,
 * NuGet, Go modules): the major version ("0.x" lines are major.minor, as caret ranges read them). PEP 440, Maven,
 * RubyGems and Composer projects keep branches per major.minor (Django 4.2 / 5.0, Spring 5.3 / 6.0, Rails 7.0 / 7.1,
 * Symfony 5.4 / 6.4), as does the Go toolchain (stdlib 1.21 / 1.22). Distribution packages (dpkg, rpm, apk) and
 * generic schemes: unknown (null), so callers keep their line-blind behaviour.
 */
function lineDepth(id: SchemeId | null, name: string | null): number | null {
  switch (id) {
    case "semver":
    case "nuget":
      return 1;
    case "go":
      return name === "stdlib" || name === "toolchain" ? 2 : 1;
    case "pep440":
    case "maven":
    case "rubygems":
    case "packagist":
      return 2;
    default:
      return null;
  }
}

const stripZeros = (s: string) => s.replace(/^0+(?=\d)/, "");

/**
 * Release line of a version in its ecosystem: "4" for npm 4.2.1, "0.3" for npm 0.3.5, "4.2" for PyPI 4.2.11 or
 * Maven 4.2.1.RELEASE, "1!2.0" for PyPI 1!2.0.3 (epoch kept). Null when the scheme has no line notion or the
 * version does not start with a release number. Two versions are on the same line when their keys are equal.
 */
export function releaseLine(ecosystem: string, version: string, name: string | null = null, scanner: ScannerModule | null = null): string | null {
  if (typeof version !== "string" || version.length > 256) return null;
  const { id } = schemeIdOf(scanner, ecosystem);
  let depth = lineDepth(id, name);
  if (depth === null) return null;
  let v = version.trim().replace(/^=?\s*v(?=\d)/i, "");
  let epoch = "";
  if (id === "pep440") {
    const m = /^(\d+)!/.exec(v);
    if (m) {
      epoch = stripZeros(m[1]!) + "!";
      v = v.slice(m[0].length);
    }
  }
  const m = /^\d+(?:\.\d+)*/.exec(v);
  if (!m) return null;
  const parts = m[0].split(".").map(stripZeros);
  if ((id === "semver" || id === "nuget" || id === "go") && parts[0] === "0") depth = 2;
  while (parts.length < depth) parts.push("0");
  return epoch + parts.slice(0, depth).join(".");
}

/** True when going from `from` to `to` crosses a major version (1.x -> 2.x). Unknown majors: false. */
export function crossesMajor(from: string | null, to: string | null): boolean {
  if (!from || !to) return false;
  const a = majorOf(from);
  const b = majorOf(to);
  return a !== null && b !== null && b > a;
}
