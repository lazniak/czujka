// Composer versions: normalisation as Composer\Semver\VersionParser::normalize
// (https://github.com/composer/semver/blob/main/src/VersionParser.php) and ordering as
// Composer\Semver\Comparator, i.e. PHP version_compare() on the normalised string:
// dev < alpha < beta < RC < stable < patch.
// Branch names ("dev-master", "1.x-dev") and "x as y" aliases are not comparable versions: parse returns null.

import { cmpNum, inputOk, isDigits, makeScheme } from "./util.ts";

export interface PackagistVersion {
  /** Normalised version, e.g. "1.0.0.0-beta2". */
  normalized: string;
  /** version_compare tokens of the normalised string. */
  tokens: string[];
}

const MODIFIER = "[._-]?(?:(stable|beta|b|RC|alpha|a|patch|pl|p)((?:[.-]?\\d+)*)?)?([.-]?dev)?";
const CLASSICAL = new RegExp(`^v?(\\d{1,5})(\\.\\d+)?(\\.\\d+)?(\\.\\d+)?${MODIFIER}$`, "i");
const DATE = new RegExp(`^v?(\\d{4}(?:[.:-]?\\d{2}){1,6}(?:[.:-]?\\d{1,3}){0,2})${MODIFIER}$`, "i");

function expandStability(s: string): string {
  switch (s.toLowerCase()) {
    case "a":
      return "alpha";
    case "b":
      return "beta";
    case "p":
    case "pl":
      return "patch";
    case "rc":
      return "RC";
    default:
      return s.toLowerCase();
  }
}

export function parsePackagist(v: string): PackagistVersion | null {
  if (!inputOk(v)) return null;
  let s = v.trim();
  if (/\s/.test(s)) return null; // "x as y" aliases and stray spaces
  s = s.replace(/@(?:stable|RC|beta|alpha|dev)$/i, ""); // stability flag
  if (/^dev-/i.test(s) || /^(?:master|trunk|default)$/.test(s)) return null; // branch
  const build = /^([^,+]+)\+.+$/.exec(s); // build metadata
  if (build) s = build[1] as string;

  let release: string[];
  let rest: RegExpExecArray;
  const c = CLASSICAL.exec(s);
  if (c) {
    release = [c[1] as string, ...[c[2], c[3], c[4]].map((p) => (p ? p.slice(1) : "0"))];
    rest = c;
  } else {
    const d = DATE.exec(s);
    if (!d) return null;
    release = (d[1] as string).split(/\D/);
    rest = d;
  }
  const off = c ? 5 : 2;
  const stability = rest[off];
  const stabilityNums = rest[off + 1] ?? "";
  const dev = rest[off + 2];

  let normalized = release.join(".");
  const tokens = [...release];
  if (stability && stability.toLowerCase() !== "stable") {
    const word = expandStability(stability);
    const nums = stabilityNums.replace(/^[.-]+/, "");
    normalized += `-${word}${nums}`;
    tokens.push(word, ...nums.split(/[.-]/).filter((x) => x.length > 0));
  } else if (stability) {
    return { normalized, tokens };
  }
  if (dev) {
    normalized += "-dev";
    tokens.push("dev");
  }
  return { normalized, tokens };
}

// PHP version_compare special forms; any other string ranks -1. Numbers rank as "#" (4).
function special(form: string): number {
  if (form.startsWith("dev")) return 0;
  if (form.startsWith("alpha") || form.startsWith("a")) return 1;
  if (form.startsWith("beta") || form.startsWith("b")) return 2;
  if (form.startsWith("RC") || form.startsWith("rc")) return 3;
  if (form.startsWith("#")) return 4;
  if (form.startsWith("pl") || form.startsWith("p")) return 5;
  return -1;
}

export function comparePackagistParsed(a: PackagistVersion, b: PackagistVersion): number {
  const x = a.tokens;
  const y = b.tokens;
  const n = Math.min(x.length, y.length);
  for (let i = 0; i < n; i++) {
    const p = x[i] as string;
    const q = y[i] as string;
    const pn = isDigits(p);
    const qn = isDigits(q);
    const r = pn && qn ? cmpNum(p, q) : (pn ? 4 : special(p)) - (qn ? 4 : special(q));
    if (r !== 0) return r;
  }
  if (x.length > n) {
    const p = x[n] as string;
    return isDigits(p) ? 1 : special(p) - 4;
  }
  if (y.length > n) {
    const q = y[n] as string;
    return isDigits(q) ? -1 : 4 - special(q);
  }
  return 0;
}

export const packagist = makeScheme("packagist", parsePackagist, comparePackagistParsed);
