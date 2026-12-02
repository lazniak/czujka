// Shared helpers for version schemes: input guard, overflow-free number compare, scheme factory.

import type { SchemeId } from "../../core/ecosystems.ts";
import type { VersionScheme } from "../../core/contracts.ts";
import { CzujkaError } from "../../core/types.ts";

/** Longer inputs are never versions. Bounds the work of every parser. */
export const MAX_VERSION_LENGTH = 256;

/** True when v is a string of acceptable length. */
export function inputOk(v: unknown): v is string {
  return typeof v === "string" && v.length > 0 && v.length <= MAX_VERSION_LENGTH;
}

/** Normalises any comparison result to -1, 0 or 1. */
export function sign(n: number): number {
  return n < 0 ? -1 : n > 0 ? 1 : 0;
}

/** Ordinal (code unit) string comparison, like strcmp / Java String.compareTo. */
export function cmpStr(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function stripZeros(s: string): string {
  let i = 0;
  while (i < s.length - 1 && s.charCodeAt(i) === 48) i++;
  return s.slice(i);
}

/**
 * Compares two non-empty ASCII digit strings by numeric value without converting to Number,
 * so huge digit runs never overflow: strip leading zeros, then length, then lexicographic.
 */
export function cmpNum(a: string, b: string): number {
  const x = stripZeros(a);
  const y = stripZeros(b);
  if (x.length !== y.length) return x.length < y.length ? -1 : 1;
  return cmpStr(x, y);
}

/** True when s is a non-empty run of ASCII digits. */
export function isDigits(s: string): boolean {
  return /^[0-9]+$/.test(s);
}

/** Builds a VersionScheme from a parser and a comparator over parsed values. */
export function makeScheme<T>(id: SchemeId, parse: (v: string) => T | null, cmp: (a: T, b: T) => number): VersionScheme {
  const need = (v: string): T => {
    const p = parse(v);
    if (p === null) throw new CzujkaError("version.unparsable", 400, { version: v, scheme: id });
    return p;
  };
  return Object.freeze({
    id,
    parse: (v: string): T | null => parse(v),
    compare: (a: string, b: string): number => {
      const pa = need(a);
      const pb = need(b);
      return sign(cmp(pa, pb));
    },
    valid: (v: string): boolean => parse(v) !== null,
  });
}
