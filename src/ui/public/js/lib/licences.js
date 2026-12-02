// Licence families of OSV records and the source behind each OSV feed. Mirrors PREFIX_FAMILY in
// src/feeds/sources.ts until GET /sources returns the prefixes itself (docs/research/uwagi-ui-2.md).
// Pure: importable in Bun tests.

/** Source id -> identifier prefixes of its records. */
export const FAMILY_PREFIXES = {
  "osv-ghsa": ["GHSA"],
  "osv-pypa": ["PYSEC", "PSF"],
  "osv-rustsec": ["RUSTSEC"],
  "osv-go": ["GO"],
  "osv-mal": ["MAL"],
  "osv-ossfuzz": ["OSV"],
  "osv-eef": ["EEF"],
  "osv-haskell": ["HSEC"],
  "osv-rconsortium": ["RSEC"],
  "osv-opam": ["OSEC"],
  "osv-julia": ["JLSEC"],
  "osv-drupal": ["DRUPAL"],
  "osv-curl": ["CURL"],
  "osv-android": ["ASB", "PUB"],
  "osv-gsd": ["GSD"],
  "osv-bitnami": ["BIT"],
  "osv-debian": ["DSA", "DLA", "DTSA", "DEBIAN"],
  "osv-ubuntu": ["USN", "UBUNTU", "LSN"],
  "osv-alpine": ["ALPINE"],
  "osv-redhat": ["RHSA", "RHBA", "RHEA", "RHLW"],
  "osv-almalinux": ["ALSA", "ALBA", "ALEA"],
  "osv-rocky": ["RLSA", "RXSA"],
};

/** OSV ecosystem feed label -> licence family source id (feeds whose records all come from one publisher). */
export const ECOSYSTEM_SOURCE = {
  Debian: "osv-debian",
  Ubuntu: "osv-ubuntu",
  Alpine: "osv-alpine",
  "Red Hat": "osv-redhat",
  AlmaLinux: "osv-almalinux",
  "Rocky Linux": "osv-rocky",
  Bitnami: "osv-bitnami",
  Hackage: "osv-haskell",
  CRAN: "osv-rconsortium",
};

/**
 * Identifier prefixes of a source: from the server when it sends them, otherwise from the table above.
 * @param {{ id: string, idPrefixes?: string[] }} source
 * @returns {string[]}
 */
export function prefixesOf(source) {
  if (Array.isArray(source.idPrefixes) && source.idPrefixes.length) return source.idPrefixes;
  return /** @type {Record<string, string[]>} */ (FAMILY_PREFIXES)[source.id] ?? [];
}

/**
 * The licence source behind a feed: OSV feeds of one publisher map to that family, other feeds to their source.
 * @param {{ id: string, sourceId: string, label: string }} feed
 * @param {Array<{ id: string }>} sources
 */
export function sourceOfFeed(feed, sources) {
  const id = feed.sourceId === "osv" ? /** @type {Record<string, string>} */ (ECOSYSTEM_SOURCE)[feed.label] ?? null : feed.sourceId;
  return id ? sources.find((s) => s.id === id) ?? null : null;
}

/**
 * True when turning the feed on needs the user's own decision: its source is optional because of its licence.
 * @param {{ id: string, sourceId: string, label: string, enabled: boolean }} feed
 * @param {Array<{ id: string, mode: string }>} sources
 */
export function needsConsent(feed, sources) {
  const s = sourceOfFeed(feed, sources);
  return !feed.enabled && !!s && s.mode === "optional";
}
