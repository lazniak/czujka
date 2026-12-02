// Links to public sources. Pure functions: importable in Bun tests.
// Rule: external links are https only; anything else (javascript:, data:, http:, relative-looking tricks) is dropped.

/**
 * @param {unknown} input
 * @returns {string | null} normalised https URL or null
 */
export function safeExternalUrl(input) {
  if (typeof input !== "string") return null;
  const s = input.trim();
  if (!/^https:\/\//i.test(s)) return null;
  if (/[\u0000-\u001f\u007f\s]/.test(s)) return null;
  let u;
  try {
    u = new URL(s);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" || !u.hostname || u.username || u.password) return null;
  return u.href;
}

/**
 * For href/src attributes built by the panel: internal paths ("/x", "#/x") or safe https.
 * @param {string} v
 * @returns {string | null}
 */
export function safeHref(v) {
  if (typeof v !== "string") return null;
  const s = v.trim();
  if (s.startsWith("#")) return s;
  if (s.startsWith("/") && !s.startsWith("//") && !s.includes("\\")) return s;
  if (s.startsWith("blob:") && s.startsWith("blob:" + (globalThis.location?.origin ?? "\u0000"))) return s;
  return safeExternalUrl(s);
}

/** @param {string} url */
export function urlDomain(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

const ENC = encodeURIComponent;

/**
 * Best public page for an identifier of any family.
 * @param {string} id
 */
export function advisoryUrl(id) {
  const u = String(id).trim().toUpperCase();
  if (u.startsWith("CVE-")) return `https://www.cve.org/CVERecord?id=${ENC(u)}`;
  if (u.startsWith("GHSA-")) return `https://github.com/advisories/${ENC(String(id).trim())}`;
  if (u.startsWith("RUSTSEC-")) return `https://rustsec.org/advisories/${ENC(u)}.html`;
  if (u.startsWith("GO-")) return `https://pkg.go.dev/vuln/${ENC(u)}`;
  if (u.startsWith("EUVD-")) return `https://euvd.enisa.europa.eu/vulnerability/${ENC(u)}`;
  return `https://osv.dev/vulnerability/${ENC(String(id).trim())}`;
}

/** @param {string} cve */
export const nvdUrl = (cve) => `https://nvd.nist.gov/vuln/detail/${ENC(cve)}`;
/** @param {string} cve */
export const kevUrl = (cve) => `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${ENC(cve)}`;
/** @param {string} cve */
export const epssUrl = (cve) => `https://api.first.org/data/v1/epss?cve=${ENC(cve)}`;
/** @param {string} product */
export const eolUrl = (product) => `https://endoflife.date/${ENC(product)}`;

/** @param {string} cwe */
export function cweUrl(cwe) {
  const m = /^CWE-(\d+)$/i.exec(String(cwe).trim());
  return m ? `https://cwe.mitre.org/data/definitions/${m[1]}.html` : null;
}

/** Registry pages, mirrors src/core/ecosystems.ts. */
const REGISTRY = {
  npm: "https://www.npmjs.com/package/{name}",
  pypi: "https://pypi.org/project/{name}/",
  "crates.io": "https://crates.io/crates/{name}",
  go: "https://pkg.go.dev/{name}",
  maven: "https://central.sonatype.com/artifact/{name}",
  nuget: "https://www.nuget.org/packages/{name}",
  packagist: "https://packagist.org/packages/{name}",
  rubygems: "https://rubygems.org/gems/{name}",
  hex: "https://hex.pm/packages/{name}",
  pub: "https://pub.dev/packages/{name}",
  "github actions": "https://github.com/{name}",
  hackage: "https://hackage.haskell.org/package/{name}",
  cran: "https://cran.r-project.org/package={name}",
};

/**
 * @param {string} ecosystem
 * @param {string} name
 * @returns {string | null}
 */
export function registryUrl(ecosystem, name) {
  const tpl = REGISTRY[/** @type {keyof typeof REGISTRY} */ (String(ecosystem).toLowerCase())];
  if (!tpl) return null;
  const n = String(ecosystem).toLowerCase() === "maven" ? String(name).replace(":", "/") : String(name);
  return tpl.replace("{name}", n.split("/").map(ENC).join("/"));
}

/** Identifier families the panel can link directly. */
export const ID_PATTERN = /^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|MAL-\d{4}-\d+|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d{4}|GO-\d{4}-\d{4,}|EUVD-\d{4}-\d+|OSV-\d{4}-\d+|DSA-\d+-\d+|USN-\d+-\d+)$/i;

/** @param {string} s */
export function looksLikeId(s) {
  return ID_PATTERN.test(String(s).trim());
}
