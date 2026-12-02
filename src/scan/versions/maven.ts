// Apache Maven ComparableVersion, ported from maven-artifact 3.9.9
// (https://github.com/apache/maven/blob/maven-3.9.9/maven-artifact/src/main/java/org/apache/maven/artifact/versioning/ComparableVersion.java).
// Items are split on ".", "-" and digit/letter transitions; "-" and transitions open nested lists; trailing null
// items (0, "", ga, final, release, empty lists) are trimmed; qualifiers order
// alpha < beta < milestone < rc = cr < snapshot < "" = ga = final = release < sp < unknown (lexical), case-insensitive.
// Maven accepts any string; here empty strings, whitespace and control characters are rejected.
// Only ASCII digits count as digits (Java's Character.isDigit also accepts other Unicode digits).

import { cmpNum, cmpStr, inputOk, makeScheme } from "./util.ts";

/** Parsed item: a number (digit string without leading zeros), a qualifier, or a nested list. */
export type MavenItem = { t: "num"; v: string } | { t: "str"; v: string } | { t: "list"; v: MavenItem[] };
export type MavenVersion = MavenItem[];

const QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
const ALIASES: Record<string, string> = { ga: "", final: "", release: "", cr: "rc" };
const RELEASE_INDEX = String(QUALIFIERS.indexOf(""));

function strItem(value: string, followedByDigit: boolean): MavenItem {
  let v = value;
  if (followedByDigit && v.length === 1) {
    // a1 = alpha-1, b1 = beta-1, m1 = milestone-1
    if (v === "a") v = "alpha";
    else if (v === "b") v = "beta";
    else if (v === "m") v = "milestone";
  }
  return { t: "str", v: Object.hasOwn(ALIASES, v) ? (ALIASES[v] as string) : v };
}

function numItem(buf: string): MavenItem {
  let i = 0;
  while (i < buf.length - 1 && buf.charCodeAt(i) === 48) i++;
  return { t: "num", v: buf.length === 0 ? "0" : buf.slice(i) };
}

function parseItem(isDigit: boolean, buf: string): MavenItem {
  return isDigit ? numItem(buf) : strItem(buf, false);
}

function comparableQualifier(q: string): string {
  const i = QUALIFIERS.indexOf(q);
  return i === -1 ? `${QUALIFIERS.length}-${q}` : String(i);
}

function isNull(item: MavenItem): boolean {
  if (item.t === "num") return item.v === "0";
  if (item.t === "str") return comparableQualifier(item.v) === RELEASE_INDEX;
  return item.v.length === 0;
}

function normalize(list: MavenItem[]): void {
  for (let i = list.length - 1; i >= 0; i--) {
    const last = list[i] as MavenItem;
    if (isNull(last)) list.splice(i, 1); // remove null trailing items: 0, "", empty list
    else if (last.t !== "list") break;
  }
}

const isAsciiDigit = (c: number): boolean => c >= 48 && c <= 57;

export function parseMaven(v: string): MavenVersion | null {
  if (!inputOk(v)) return null;
  const s = v.trim();
  if (s.length === 0 || /[\s\x00-\x1f\x7f]/.test(s)) return null;
  const version = s.toLowerCase();

  const items: MavenItem[] = [];
  let list = items;
  const stack: MavenItem[][] = [list];
  const push = (): void => {
    const next: MavenItem[] = [];
    list.push({ t: "list", v: next });
    list = next;
    stack.push(list);
  };
  let isDigit = false;
  let start = 0;

  for (let i = 0; i < version.length; i++) {
    const c = version.charCodeAt(i);
    if (c === 46 /* . */) {
      list.push(i === start ? { t: "num", v: "0" } : parseItem(isDigit, version.slice(start, i)));
      start = i + 1;
    } else if (c === 45 /* - */) {
      list.push(i === start ? { t: "num", v: "0" } : parseItem(isDigit, version.slice(start, i)));
      start = i + 1;
      push();
    } else if (isAsciiDigit(c)) {
      if (!isDigit && i > start) {
        // 1.0.0.X1 < 1.0.0-X2: treat .X as -X for any string qualifier X
        if (list.length > 0) push();
        list.push(strItem(version.slice(start, i), true));
        start = i;
        push();
      }
      isDigit = true;
    } else {
      if (isDigit && i > start) {
        list.push(parseItem(true, version.slice(start, i)));
        start = i;
        push();
      }
      isDigit = false;
    }
  }
  if (version.length > start) {
    if (!isDigit && list.length > 0) push();
    list.push(parseItem(isDigit, version.slice(start)));
  }
  while (stack.length > 0) normalize(stack.pop() as MavenItem[]);
  return items;
}

// Java's IntItem/LongItem/BigIntegerItem all compare by numeric value; one numeric kind suffices here.
function cmpItem(a: MavenItem, b: MavenItem | null): number {
  if (a.t === "num") {
    if (b === null) return a.v === "0" ? 0 : 1; // 1.0 == 1, 1.1 > 1
    if (b.t === "num") return cmpNum(a.v, b.v);
    return 1; // 1.1 > 1-sp, 1.1 > 1-1
  }
  if (a.t === "str") {
    if (b === null) return cmpStr(comparableQualifier(a.v), RELEASE_INDEX); // 1-rc < 1, 1-ga > 1
    if (b.t === "str") return cmpStr(comparableQualifier(a.v), comparableQualifier(b.v));
    return -1; // 1.any < 1.1, 1.any < 1-1
  }
  if (b === null) {
    // Compare the entire list with null, not just the first item (MNG-6964).
    for (const it of a.v) {
      const r = cmpItem(it, null);
      if (r !== 0) return r;
    }
    return 0;
  }
  if (b.t === "num") return -1; // 1-1 < 1.0.x
  if (b.t === "str") return 1; // 1-1 > 1-sp
  return cmpList(a.v, b.v);
}

function cmpList(a: MavenItem[], b: MavenItem[]): number {
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const l = a[i] ?? null;
    const r = b[i] ?? null;
    const res = l === null ? (r === null ? 0 : -cmpItem(r, null)) : cmpItem(l, r);
    if (res !== 0) return res;
  }
  return 0;
}

export const maven = makeScheme("maven", parseMaven, cmpList);
