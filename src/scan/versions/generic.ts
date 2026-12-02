// Fallback scheme for ecosystems without a dedicated one (Hackage, CRAN, unknown).
// A leading "v" before a digit is dropped; the rest is split into numeric runs and letter runs, every other
// character only separates. Runs compare position by position: numbers by value, letters case-insensitively,
// and a number sorts above letters at the same position. A shorter version behaves as if padded with zeros,
// so "1.0" == "1", "1.0.1" > "1" and "1.0-beta" < "1" (a trailing letter run reads as a pre-release).
// This is a total order and agrees with SemVer, PEP 440 and Maven on plain dotted numbers.

import { cmpNum, cmpStr, inputOk, isDigits, makeScheme } from "./util.ts";

export interface GenericVersion {
  /** Digit runs as written, letter runs lower-cased. */
  tokens: string[];
}

export function parseGeneric(v: string): GenericVersion | null {
  if (!inputOk(v)) return null;
  const s = v.trim().replace(/^[vV](?=[0-9])/, "");
  const tokens = s.match(/[0-9]+|[A-Za-z]+/g);
  if (!tokens) return null;
  return { tokens: tokens.map((t) => t.toLowerCase()) };
}

export function compareGenericParsed(a: GenericVersion, b: GenericVersion): number {
  const n = Math.max(a.tokens.length, b.tokens.length);
  for (let i = 0; i < n; i++) {
    const x = a.tokens[i] ?? "0";
    const y = b.tokens[i] ?? "0";
    const xn = isDigits(x);
    const yn = isDigits(y);
    const r = xn && yn ? cmpNum(x, y) : xn ? 1 : yn ? -1 : cmpStr(x, y);
    if (r !== 0) return r;
  }
  return 0;
}

export const generic = makeScheme("generic", parseGeneric, compareGenericParsed);
