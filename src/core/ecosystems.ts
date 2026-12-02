// Ecosystem names and package-name normalisation shared by feeds (writing) and engine/scanner (reading).
// Both sides MUST use these functions, otherwise lookups silently miss.

/** Version scheme a given ecosystem uses. Implementations live in src/scan/versions. */
export type SchemeId = "semver" | "pep440" | "maven" | "rubygems" | "packagist" | "nuget" | "go" | "dpkg" | "apk" | "rpm" | "generic";

export interface EcosystemInfo {
  /** Canonical spelling as used by OSV. */
  id: string;
  scheme: SchemeId;
  /** OSV dump directory name (differs only by URL encoding). */
  osvName: string;
  /** purl type, when one exists. */
  purl: string | null;
  /**
   * Downloaded right after install. Everything with a clear licence and a modest size is on by default, on
   * purpose: if feeds were switched on only when a scan finds an ecosystem, the download itself would tell the
   * source "this address just started a project in X". Only the user-consent feeds (auto: false) stay off.
   */
  defaultOn: boolean;
  /**
   * May be switched on automatically when a scan finds this ecosystem. False = only the user turns it on,
   * after seeing the licence note (unclear licence, share-alike, or a very large download).
   * See docs/research/zrodla-licencje.md.
   */
  auto: boolean;
  group: "language" | "os" | "other";
  /** Template for a link to the package page in its registry. {name} is URL-encoded. */
  registryUrl: string | null;
}

const E = (
  id: string,
  scheme: SchemeId,
  purl: string | null,
  defaultOn: boolean,
  group: EcosystemInfo["group"],
  registryUrl: string | null = null,
  auto = true,
): EcosystemInfo => ({ id, scheme, osvName: id, purl, defaultOn, group, registryUrl, auto });

export const ECOSYSTEMS: readonly EcosystemInfo[] = [
  E("npm", "semver", "npm", true, "language", "https://www.npmjs.com/package/{name}"),
  E("PyPI", "pep440", "pypi", true, "language", "https://pypi.org/project/{name}/"),
  E("crates.io", "semver", "cargo", true, "language", "https://crates.io/crates/{name}"),
  E("Go", "go", "golang", true, "language", "https://pkg.go.dev/{name}"),
  E("Maven", "maven", "maven", true, "language", "https://central.sonatype.com/artifact/{name}"),
  E("NuGet", "nuget", "nuget", true, "language", "https://www.nuget.org/packages/{name}"),
  E("Packagist", "packagist", "composer", true, "language", "https://packagist.org/packages/{name}"),
  E("RubyGems", "rubygems", "gem", true, "language", "https://rubygems.org/gems/{name}"),
  E("Hex", "semver", "hex", true, "language", "https://hex.pm/packages/{name}"),
  E("Pub", "semver", "pub", true, "language", "https://pub.dev/packages/{name}"),
  E("GitHub Actions", "semver", "githubactions", true, "language", "https://github.com/{name}"),
  E("SwiftURL", "semver", "swift", true, "language"),
  E("Hackage", "generic", "hackage", true, "language", "https://hackage.haskell.org/package/{name}"),
  E("CRAN", "generic", "cran", true, "language", "https://cran.r-project.org/package={name}"),
  E("Bitnami", "semver", "bitnami", true, "other"),
  // Linux distributions. Licence notes: docs/research/zrodla-licencje.md.
  // Debian: no explicit data licence -> user only. Ubuntu: CC-BY-SA 4.0 and ~940 MB -> user only.
  E("Debian", "dpkg", "deb", false, "os", null, false),
  E("Ubuntu", "dpkg", "deb", false, "os", null, false),
  E("Alpine", "apk", "apk", true, "os"), // CC-BY-SA 4.0, small
  E("Rocky Linux", "rpm", "rpm", true, "os"), // BSD-3-Clause
  E("AlmaLinux", "rpm", "rpm", true, "os"), // MIT
  E("Red Hat", "rpm", "rpm", true, "os"), // CC-BY 4.0
  // Deliberately absent: Chainguard and Wolfi (CC-BY-NC-ND 4.0), SUSE, openSUSE, Mageia, openEuler,
  // MinimOS and others with no licence stated in the OSV documentation. Czujka does not download them.
];

const BY_LOWER = new Map(ECOSYSTEMS.map((e) => [e.id.toLowerCase(), e]));
const ALIASES: Record<string, string> = {
  pypi: "PyPI", pip: "PyPI", python: "PyPI",
  node: "npm", nodejs: "npm", javascript: "npm", yarn: "npm", pnpm: "npm", bun: "npm",
  cargo: "crates.io", rust: "crates.io", crates: "crates.io",
  golang: "Go",
  java: "Maven", gradle: "Maven",
  dotnet: "NuGet", "c#": "NuGet", csharp: "NuGet",
  composer: "Packagist", php: "Packagist",
  gem: "RubyGems", ruby: "RubyGems", bundler: "RubyGems",
  elixir: "Hex", erlang: "Hex",
  dart: "Pub", flutter: "Pub",
  actions: "GitHub Actions", "github-actions": "GitHub Actions", githubactions: "GitHub Actions",
  swift: "SwiftURL",
  deb: "Debian",
  apk: "Alpine",
  rocky: "Rocky Linux", alma: "AlmaLinux", rhel: "Red Hat", redhat: "Red Hat",
};

/** "Debian:12" -> "Debian". */
export function baseEcosystem(full: string): string {
  const i = full.indexOf(":");
  return i < 0 ? full : full.slice(0, i);
}

/** Accepts any spelling an agent or a purl may use. Returns the canonical id, or null when unknown. */
export function resolveEcosystem(input: string): EcosystemInfo | null {
  const key = baseEcosystem(input.trim()).toLowerCase();
  const hit = BY_LOWER.get(key) ?? BY_LOWER.get((ALIASES[key] ?? "").toLowerCase());
  return hit ?? null;
}

/**
 * Canonical package name for storage and lookup.
 * - PyPI: PEP 503 (lower case, runs of - _ . become one -).
 * - npm, Packagist, NuGet, Hex, Pub, GitHub Actions, crates.io: lower case.
 * - Maven: "group:artifact", lower case.
 * - Go, RubyGems and OS packages: as published (case-sensitive).
 */
export function normalizeName(ecosystem: string, name: string): string {
  const n = name.trim();
  switch (baseEcosystem(ecosystem)) {
    case "PyPI":
      return n.toLowerCase().replace(/[-_.]+/g, "-");
    case "npm":
    case "Packagist":
    case "NuGet":
    case "Hex":
    case "Pub":
    case "GitHub Actions":
    case "crates.io":
    case "Maven":
      return n.toLowerCase();
    default:
      return n;
  }
}

/** Public page of a package in its registry, for "direct link to source" in the panel. */
export function registryLink(ecosystem: string, name: string): string | null {
  const info = resolveEcosystem(ecosystem);
  if (!info?.registryUrl) return null;
  const encoded = info.id === "Maven" ? name.replace(":", "/") : name;
  return info.registryUrl.replace("{name}", encoded.split("/").map(encodeURIComponent).join("/"));
}

/** Best public page for an advisory id. Used for links when the record has no ADVISORY reference. */
export function advisoryLink(id: string): string {
  const u = id.toUpperCase();
  if (u.startsWith("CVE-")) return `https://www.cve.org/CVERecord?id=${u}`;
  if (u.startsWith("GHSA-")) return `https://github.com/advisories/${id}`;
  if (u.startsWith("EUVD-")) return `https://euvd.enisa.europa.eu/vulnerability/${u}`;
  return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
}
