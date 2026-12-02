// Debian package versions (Debian Policy 5.6.12,
// https://www.debian.org/doc/debian-policy/ch-controlfields.html#version) compared like dpkg's verrevcmp:
// [epoch:]upstream_version[-debian_revision], the revision being everything after the LAST hyphen.
// In the non-digit parts "~" sorts before everything, even the end of the part, then letters, then other
// characters; digit runs compare numerically. dpkg only warns about an upstream version that does not start
// with a digit, so such versions are accepted; invalid characters are rejected.

import { cmpNum, inputOk, makeScheme } from "./util.ts";

export interface DpkgVersion {
  epoch: string;
  upstream: string;
  /** Empty when the version has no revision (same as dpkg). */
  revision: string;
}

export function parseDpkg(v: string): DpkgVersion | null {
  if (!inputOk(v)) return null;
  const s = v.trim();
  let epoch = "0";
  let rest = s;
  const colon = s.indexOf(":");
  if (colon >= 0) {
    epoch = s.slice(0, colon);
    if (!/^[0-9]+$/.test(epoch)) return null;
    rest = s.slice(colon + 1);
  }
  const hyphen = rest.lastIndexOf("-");
  const upstream = hyphen >= 0 ? rest.slice(0, hyphen) : rest;
  const revision = hyphen >= 0 ? rest.slice(hyphen + 1) : "";
  if (upstream.length === 0) return null;
  if (hyphen >= 0 && revision.length === 0) return null;
  if (!/^[A-Za-z0-9.+~:-]+$/.test(upstream)) return null;
  if (!/^[A-Za-z0-9.+~]*$/.test(revision)) return null;
  // A colon in the upstream version is only allowed when an epoch is present.
  if (colon < 0 && upstream.includes(":")) return null;
  return { epoch, upstream, revision };
}

const isDigit = (c: number): boolean => c >= 48 && c <= 57;
const isAlpha = (c: number): boolean => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);

/** dpkg order(): digits and the end 0, "~" -1, letters their code, anything else code + 256. */
function order(c: number): number {
  if (Number.isNaN(c) || isDigit(c)) return 0;
  if (isAlpha(c)) return c;
  if (c === 126) return -1;
  return c + 256;
}

/** dpkg verrevcmp(). */
export function verrevcmp(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    while ((i < a.length && !isDigit(a.charCodeAt(i))) || (j < b.length && !isDigit(b.charCodeAt(j)))) {
      const ac = order(a.charCodeAt(i));
      const bc = order(b.charCodeAt(j));
      if (ac !== bc) return ac - bc;
      i++;
      j++;
    }
    let si = i;
    let sj = j;
    while (si < a.length && isDigit(a.charCodeAt(si))) si++;
    while (sj < b.length && isDigit(b.charCodeAt(sj))) sj++;
    const da = a.slice(i, si);
    const db = b.slice(j, sj);
    if (da.length > 0 || db.length > 0) {
      const r = cmpNum(da || "0", db || "0");
      if (r !== 0) return r;
    }
    i = si;
    j = sj;
  }
  return 0;
}

export function compareDpkgParsed(a: DpkgVersion, b: DpkgVersion): number {
  return cmpNum(a.epoch, b.epoch) || verrevcmp(a.upstream, b.upstream) || verrevcmp(a.revision, b.revision);
}

export const dpkg = makeScheme("dpkg", parseDpkg, compareDpkgParsed);
