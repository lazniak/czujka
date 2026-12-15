// Safe version from the installed version's own release line (TASKS: "Wersja bezpieczna z tej samej gałęzi
// wydań"). Property-style: random multi-branch advisories over several ecosystems, checked through the real
// version schemes and OSV range evaluation, in check_packages and in stored findings.

import { afterEach, describe, expect, test } from "bun:test";
import type { OsvRange } from "../../src/core/types.ts";
import { releaseLine } from "../../src/engine/versions.ts";
import { isAffected, schemeForEcosystem } from "../../src/scan/index.ts";
import { addAdvisory, comp, harness, type Harness } from "./helpers.ts";

let h: Harness;
afterEach(() => h?.cleanup());

/** Harness whose scanner evaluates ranges with the real schemes (scanPath stays fake). */
function realHarness(): Harness {
  const x = harness();
  x.scanner.isAffected = isAffected;
  x.scanner.scheme = (eco?: string) => schemeForEcosystem(eco ?? "npm");
  return x;
}

/** mulberry32: small seeded PRNG, so a failure names a reproducible case. */
function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface Eco {
  id: string;
  /** Leading release numbers that name a line in this ecosystem. */
  depth: 1 | 2;
  type: OsvRange["type"];
}

const ECOS: Eco[] = [
  { id: "npm", depth: 1, type: "SEMVER" },
  { id: "crates.io", depth: 1, type: "SEMVER" },
  { id: "Go", depth: 1, type: "SEMVER" },
  { id: "NuGet", depth: 1, type: "ECOSYSTEM" },
  { id: "PyPI", depth: 2, type: "ECOSYSTEM" },
  { id: "Maven", depth: 2, type: "ECOSYSTEM" },
  { id: "RubyGems", depth: 2, type: "ECOSYSTEM" },
  { id: "Packagist", depth: 2, type: "ECOSYSTEM" },
];

interface Line {
  base: string;
  fixPatch: number;
}

/** 2 to 4 distinct release lines, ascending. Depth 1: distinct majors. Depth 2: distinct major.minor. */
function genLines(eco: Eco, rnd: () => number): Line[] {
  const n = 2 + Math.floor(rnd() * 3);
  const bases = new Map<string, [number, number]>();
  while (bases.size < n) {
    const maj = 1 + Math.floor(rnd() * 9);
    const min = Math.floor(rnd() * 10);
    const key = eco.depth === 1 ? String(maj) : `${maj}.${min}`;
    if (!bases.has(key)) bases.set(key, [maj, min]);
  }
  return [...bases.values()].sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(([maj, min]) => ({ base: `${maj}.${min}`, fixPatch: 2 + Math.floor(rnd() * 18) }));
}

function rangesOf(eco: Eco, lines: Line[]): OsvRange[] {
  const events: OsvRange["events"] = [];
  lines.forEach((l, i) => {
    events.push({ introduced: i === 0 ? "0" : `${l.base}.0` });
    events.push({ fixed: `${l.base}.${l.fixPatch}` });
  });
  return [{ type: eco.type, events }];
}

describe("releaseLine", () => {
  test("lines per scheme; unknown schemes and versions give null", () => {
    const cases: Array<[string, string, string | null, string | null]> = [
      ["npm", "4.2.1", null, "4"],
      ["npm", "v4.2.1", null, "4"],
      ["npm", "0.3.5", null, "0.3"],
      ["crates.io", "0.12.0", null, "0.12"],
      ["NuGet", "6.0.25", null, "6"],
      ["Go", "1.21.5", "stdlib", "1.21"],
      ["Go", "1.21.5", "github.com/x/y", "1"],
      ["PyPI", "4.2.11", null, "4.2"],
      ["PyPI", "1!2.0.3", null, "1!2.0"],
      ["PyPI", "5", null, "5.0"],
      ["Maven", "5.3.27.RELEASE", null, "5.3"],
      ["Maven", "2.17.1", null, "2.17"],
      ["RubyGems", "7.0.8.1", null, "7.0"],
      ["Packagist", "v5.4.30", null, "5.4"],
      ["npm", "04.2.1", null, "4"],
      ["Debian:12", "4.2.1-1", null, null],
      ["Alpine:v3.19", "1.2.3-r0", null, null],
      ["npm", "latest", null, null],
    ];
    for (const [eco, v, name, want] of cases) expect([eco, v, releaseLine(eco, v, name)]).toEqual([eco, v, want]);
  });
});

describe("safe version from the installed version's own line", () => {
  test("property: lowest fix on the own line, with or without a coarser record of the same vulnerability", () => {
    h = realHarness();
    const rnd = prng(0xc2c2);
    let n = 0;
    const cases: Array<{ eco: Eco; name: string; lines: Line[]; coarse: boolean }> = [];
    for (const eco of ECOS) {
      h.feeds.okFeed(eco.id, h.clock.now);
      for (let i = 0; i < 25; i++) {
        const lines = genLines(eco, rnd);
        const name = `pkg${++n}`;
        const coarse = rnd() < 0.6;
        const cve = `CVE-2026-${10000 + n}`;
        addAdvisory(h.db, { id: `GHSA-line-${String(n).padStart(4, "0")}-aaaa`, ecosystem: eco.id, name, ranges: rangesOf(eco, lines), severity: "high", aliases: [cve] });
        // an older, coarser record of the same CVE: "< highest fix" for every version, no branch fixes
        const top = lines[lines.length - 1]!;
        if (coarse) addAdvisory(h.db, { id: cve, ecosystem: eco.id, name, ranges: [{ type: eco.type, events: [{ introduced: "0" }, { fixed: `${top.base}.${top.fixPatch}` }] }], severity: "high" });
        cases.push({ eco, name, lines, coarse });
      }
    }
    for (const c of cases) {
      c.lines.forEach((l, i) => {
        const fix = `${l.base}.${l.fixPatch}`;
        const q = Math.floor(rnd() * l.fixPatch);
        const installed = i === 0 && q === 0 ? `${l.base}.1` : `${l.base}.${q}`;
        const ctx = `${c.eco.id} ${c.name} lines=${c.lines.map((x) => x.base + "." + x.fixPatch).join(",")} coarse=${c.coarse} installed=${installed}`;
        const [r] = h.engine.checkPackages([{ ecosystem: c.eco.id, name: c.name, version: installed }]);
        expect([ctx, r!.verdict, r!.hits.length, r!.hits[0]?.fixedVersion, r!.safeVersion]).toEqual([ctx, "vulnerable", 1, fix, fix]);
        expect([ctx, r!.notes.includes("major_upgrade")]).toEqual([ctx, false]);
        // the fix itself and a later patch of the same line are clean, also with the coarser record present
        for (const v of [fix, `${l.base}.${l.fixPatch + 1}`]) {
          const [ok] = h.engine.checkPackages([{ ecosystem: c.eco.id, name: c.name, version: v }]);
          expect([ctx, v, ok!.verdict, ok!.hits.length]).toEqual([ctx, v, "clean", 0]);
        }
      });
    }
  });

  test("stored findings carry the own-line fix; upgrading to it closes the finding", async () => {
    h = realHarness();
    addAdvisory(h.db, { id: "GHSA-line-0001-bbbb", name: "branchy", ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.2.9" }, { introduced: "5.0.0" }, { fixed: "5.1.3" }] }], severity: "high", aliases: ["CVE-2026-20001"] });
    addAdvisory(h.db, { id: "CVE-2026-20001", name: "branchy", ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "5.1.3" }] }], severity: "high" });
    h.scanner.result = { ...h.scanner.result, components: [comp("branchy", "4.2.1")], files: ["package-lock.json"] };
    const p = h.engine.registerProject({ path: h.mkProjectDir(), exposure: "internal" }, "cli");
    await h.engine.scanProject(p.id, "cli");
    const [f] = h.engine.listFindings({ projectId: p.id }).items;
    expect(f).toMatchObject({ refId: "GHSA-line-0001-bbbb", fixedVersion: "4.2.9", status: "open" });
    h.scanner.result.components = [comp("branchy", "4.2.9")];
    const s = await h.engine.scanProject(p.id, "cli");
    expect(s).toMatchObject({ newFindings: 0, fixedFindings: 1 });
  });

  test("fallbacks: no branch record, or a scheme without lines, keep the highest fix", () => {
    h = realHarness();
    h.feeds.okFeed("Debian", h.clock.now);
    // two single-line records that disagree: the conservative (higher) fix stays
    addAdvisory(h.db, { id: "GHSA-line-0002-cccc", name: "single", ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.2.9" }] }], severity: "high", aliases: ["CVE-2026-20002"] });
    addAdvisory(h.db, { id: "CVE-2026-20002", name: "single", ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "5.1.3" }] }], severity: "high" });
    const [a] = h.engine.checkPackages([{ ecosystem: "npm", name: "single", version: "4.2.1" }]);
    expect(a).toMatchObject({ safeVersion: "5.1.3" });
    expect(a!.hits[0]!.fixedVersion).toBe("5.1.3");
    const [a2] = h.engine.checkPackages([{ ecosystem: "npm", name: "single", version: "4.2.9" }]);
    expect(a2!.verdict).toBe("vulnerable");
    // dpkg has no release-line notion here: unchanged behaviour
    const ev = [{ introduced: "0" }, { fixed: "4.2.9" }, { introduced: "5.0.0" }, { fixed: "5.1.3" }];
    addAdvisory(h.db, { id: "GHSA-line-0003-dddd", ecosystem: "Debian:12", name: "deb", ranges: [{ type: "ECOSYSTEM", events: ev }], severity: "high", aliases: ["CVE-2026-20003"] });
    addAdvisory(h.db, { id: "CVE-2026-20003", ecosystem: "Debian:12", name: "deb", ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "5.1.3" }] }], severity: "high" });
    const [d] = h.engine.checkPackages([{ ecosystem: "Debian:12", name: "deb", version: "4.2.1" }]);
    expect(d!.hits[0]!.fixedVersion).toBe("5.1.3");
    // a malicious record is never set aside by a branch record
    addAdvisory(h.db, { id: "GHSA-line-0004-eeee", name: "evil", ranges: [{ type: "SEMVER", events: ev }], severity: "high", aliases: ["MAL-2026-20004"] });
    addAdvisory(h.db, { id: "MAL-2026-20004", name: "evil", ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "5.1.3" }] }], malicious: true });
    const [m] = h.engine.checkPackages([{ ecosystem: "npm", name: "evil", version: "4.2.9" }]);
    expect(m!.verdict).toBe("malicious");
  });

  test("needs_review: a readable version gets the fix on its own line, not the highest", () => {
    h = realHarness();
    // the second range cannot be evaluated ("zzz" is no version): needs_review for every version
    addAdvisory(h.db, {
      id: "GHSA-line-0005-ffff",
      ecosystem: "PyPI",
      name: "halfread",
      ranges: [
        { type: "ECOSYSTEM", events: [{ introduced: "4.2" }, { fixed: "4.2.11" }, { introduced: "5.0" }, { fixed: "5.0.3" }] },
        { type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "zzz" }] },
      ],
      severity: "medium",
    });
    h.feeds.okFeed("PyPI", h.clock.now);
    const [r] = h.engine.checkPackages([{ ecosystem: "PyPI", name: "halfread", version: "4.1.0" }]);
    expect(r!.hits[0]).toMatchObject({ confidence: "needs_review", fixedVersion: "5.0.3" }); // no fix on 4.1: highest
    const [s] = h.engine.checkPackages([{ ecosystem: "PyPI", name: "halfread", version: "4.2.1" }]);
    expect(s!.hits[0]!.fixedVersion).toBe("4.2.11");
  });
});
