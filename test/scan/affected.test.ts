// OSV evaluation (https://ossf.github.io/osv-schema/#evaluation) against real advisory shapes.
import { describe, expect, test } from "bun:test";
import type { OsvRange } from "../../src/core/types.ts";
import { isAffected } from "../../src/scan/affected.ts";

const eco = (events: OsvRange["events"]): OsvRange => ({ type: "ECOSYSTEM", events });
const sem = (events: OsvRange["events"]): OsvRange => ({ type: "SEMVER", events });

// GHSA-35jh-r3h4-6jhm (lodash command injection): introduced 0, fixed 4.17.21
const lodash = { ranges: [sem([{ introduced: "0" }, { fixed: "4.17.21" }])], versions: [] };

// CVE-2021-44228 / CVE-2021-45046 style ranges for log4j-core (GHSA-jfh8-c2jp-5v3q)
const log4j = {
  ranges: [
    eco([{ introduced: "2.0-beta9" }, { fixed: "2.3.1" }]),
    eco([{ introduced: "2.4" }, { fixed: "2.12.2" }]),
    eco([{ introduced: "2.13.0" }, { fixed: "2.15.0" }]),
  ],
  versions: [],
};

describe("isAffected", () => {
  test("lodash 4.17.20 vs fixed 4.17.21", () => {
    const r = isAffected("npm", "4.17.20", lodash);
    expect(r).toEqual({ affected: true, confidence: "confirmed", fixedVersion: "4.17.21", matchedRange: "<4.17.21" });
    expect(isAffected("npm", "4.17.21", lodash).affected).toBe(false);
    expect(isAffected("npm", "v4.17.20", lodash).affected).toBe(true);
  });

  test("log4j-core across branches", () => {
    const cases: Array<[string, boolean, string | null, string | null]> = [
      ["2.14.1", true, "2.15.0", ">=2.13.0 <2.15.0"],
      ["2.12.1", true, "2.12.2", ">=2.4 <2.12.2"],
      ["2.12.2", false, null, null],
      ["2.3", true, "2.3.1", ">=2.0-beta9 <2.3.1"],
      ["2.3.1", false, null, null],
      ["2.0-beta8", false, null, null],
      ["2.0-beta9", true, "2.3.1", ">=2.0-beta9 <2.3.1"],
      ["2.0-rc1", true, "2.3.1", ">=2.0-beta9 <2.3.1"],
      ["2.15.0", false, null, null],
      ["2.17.1", false, null, null],
      ["1.2.17", false, null, null],
    ];
    for (const [v, aff, fix, range] of cases) {
      const r = isAffected("Maven", v, log4j);
      expect([v, r.affected, r.fixedVersion, r.matchedRange]).toEqual([v, aff, fix, range]);
      expect(r.confidence).toBe("confirmed");
    }
  });

  test("PyPI with epoch", () => {
    const e = { ranges: [eco([{ introduced: "0" }, { fixed: "1!1.0" }])], versions: [] };
    expect(isAffected("PyPI", "2.5", e).affected).toBe(true); // 0!2.5 < 1!1.0
    expect(isAffected("PyPI", "1!0.9", e).affected).toBe(true);
    expect(isAffected("PyPI", "1!1.0", e).affected).toBe(false);
    expect(isAffected("PyPI", "1!1.0.post1", e).affected).toBe(false);
  });

  test("PyPI pre-releases and normalisation", () => {
    // requests: GHSA-j8r2-6x86-q33q, fixed 2.31.0
    const e = { ranges: [eco([{ introduced: "2.3.0" }, { fixed: "2.31.0" }])], versions: [] };
    expect(isAffected("PyPI", "2.31.0rc1", e).affected).toBe(true);
    expect(isAffected("PyPI", "2.31", e).affected).toBe(false);
    expect(isAffected("PyPI", "2.2.0", e).affected).toBe(false);
  });

  test("Debian with tilde", () => {
    const e = { ranges: [eco([{ introduced: "0" }, { fixed: "1.2.3-1~deb12u1" }])], versions: [] };
    expect(isAffected("Debian:12", "1.2.3-1~deb11u1", e).affected).toBe(true);
    expect(isAffected("Debian:12", "1.2.3-1~deb12u1", e).affected).toBe(false);
    expect(isAffected("Debian:12", "1.2.3-1", e).affected).toBe(false); // 1-1 > 1-1~deb12u1
    expect(isAffected("Debian:12", "1:0.1-1", e).affected).toBe(false); // epoch wins
  });

  test("last_affected and limit", () => {
    const la = { ranges: [eco([{ introduced: "1.0.0" }, { last_affected: "1.4.0" }])], versions: [] };
    expect(isAffected("npm", "1.4.0", la)).toMatchObject({ affected: true, matchedRange: ">=1.0.0 <=1.4.0", fixedVersion: null });
    expect(isAffected("npm", "1.4.1", la).affected).toBe(false);
    const lim = { ranges: [eco([{ introduced: "0" }, { limit: "2.0.0" }])], versions: [] };
    expect(isAffected("npm", "1.9.9", lim).affected).toBe(true);
    expect(isAffected("npm", "2.0.0", lim).affected).toBe(false);
  });

  test("open range (introduced, never fixed)", () => {
    const e = { ranges: [eco([{ introduced: "3.3.6" }])], versions: [] };
    expect(isAffected("npm", "3.3.6", e)).toEqual({ affected: true, confidence: "confirmed", fixedVersion: null, matchedRange: ">=3.3.6" });
    expect(isAffected("npm", "3.3.5", e).affected).toBe(false);
  });

  test("explicit versions list (malicious package, event-stream 3.3.6)", () => {
    const e = { ranges: [], versions: ["3.3.6"] };
    expect(isAffected("npm", "3.3.6", e)).toMatchObject({ affected: true, confidence: "confirmed", matchedRange: "=3.3.6" });
    expect(isAffected("npm", "3.3.5", e).affected).toBe(false);
    // scheme equality: "1.0" equals "1.0.0" in PEP 440
    expect(isAffected("PyPI", "1.0.0", { ranges: [], versions: ["1.0"] }).affected).toBe(true);
  });

  test("unknown or unparsable version gives needs_review", () => {
    const r = isAffected("npm", null, lodash);
    expect(r).toEqual({ affected: true, confidence: "needs_review", fixedVersion: "4.17.21", matchedRange: "<4.17.21" });
    const multi = isAffected("Maven", null, log4j);
    expect(multi.confidence).toBe("needs_review");
    expect(multi.fixedVersion).toBe("2.15.0");
    expect(multi.matchedRange).toContain("||");
    expect(isAffected("npm", "not a version", lodash)).toMatchObject({ affected: true, confidence: "needs_review" });
    expect(isAffected("npm", "", lodash).confidence).toBe("needs_review");
  });

  test("unparsable range event gives needs_review, other ranges still evaluate", () => {
    const e = { ranges: [eco([{ introduced: "0" }, { fixed: "bogus!!" }])], versions: [] };
    expect(isAffected("npm", "1.0.0", e)).toMatchObject({ affected: true, confidence: "needs_review" });
    const mixed = { ranges: [eco([{ introduced: "0" }, { fixed: "bogus!!" }]), eco([{ introduced: "0" }, { fixed: "2.0.0" }])], versions: [] };
    expect(isAffected("npm", "1.0.0", mixed)).toMatchObject({ affected: true, confidence: "confirmed", fixedVersion: "2.0.0" });
  });

  test("GIT ranges are skipped", () => {
    const e = { ranges: [{ type: "GIT" as const, repo: "https://x", events: [{ introduced: "abc" }, { fixed: "def" }] }], versions: [] };
    expect(isAffected("npm", "1.0.0", e)).toEqual({ affected: false, confidence: "confirmed", fixedVersion: null, matchedRange: null });
  });

  test("Go module versions against SEMVER ranges without v", () => {
    const e = { ranges: [sem([{ introduced: "0" }, { fixed: "0.17.0" }])], versions: [] };
    expect(isAffected("Go", "v0.16.0", e).affected).toBe(true);
    expect(isAffected("Go", "v0.0.0-20220315000000-abcdefabcdef", e).affected).toBe(true);
    expect(isAffected("Go", "v0.17.0", e).affected).toBe(false);
  });

  test("fixed version skips a fix that is itself inside another range", () => {
    const e = { ranges: [eco([{ introduced: "1.0.0" }, { fixed: "1.1.0" }]), eco([{ introduced: "1.1.0" }, { fixed: "1.2.0" }])], versions: [] };
    expect(isAffected("npm", "1.0.5", e).fixedVersion).toBe("1.2.0");
  });

  // N-01 (security review 2): a malicious package named without an exact version must not fall to "needs_review".
  test("an entry that covers every version is confirmed for an unknown or ranged version", () => {
    const mal = { ranges: [eco([{ introduced: "0" }])], versions: ["1.0.0", "1.0.1"] };
    for (const v of [null, "", ">=1.0", "^2", "*", "latest", "~> 1.2", "not a version"]) {
      expect(isAffected("PyPI", v, mal)).toEqual({ affected: true, confidence: "confirmed", fixedVersion: null, matchedRange: "*" });
      expect(isAffected("npm", v, mal).confidence).toBe("confirmed");
    }
    // a known version is evaluated as before
    expect(isAffected("npm", "9.9.9", mal)).toMatchObject({ affected: true, confidence: "confirmed" });
    // limit "*" changes nothing, a SEMVER range works the same, a second range does not narrow a union
    expect(isAffected("npm", null, { ranges: [sem([{ introduced: "0" }, { limit: "*" }])], versions: [] }).confidence).toBe("confirmed");
    expect(isAffected("npm", null, { ranges: [eco([{ introduced: "1.0.0" }, { fixed: "1.1.0" }]), eco([{ introduced: "0" }])], versions: [] }).confidence).toBe("confirmed");
    // anything with an end, a real limit or only listed versions stays needs_review
    expect(isAffected("npm", null, lodash).confidence).toBe("needs_review");
    expect(isAffected("npm", null, { ranges: [eco([{ introduced: "0" }, { last_affected: "2.0.0" }])], versions: [] }).confidence).toBe("needs_review");
    expect(isAffected("npm", null, { ranges: [eco([{ introduced: "0" }, { limit: "3.0.0" }])], versions: [] }).confidence).toBe("needs_review");
    expect(isAffected("npm", null, { ranges: [], versions: ["1.0.0"] }).confidence).toBe("needs_review");
    expect(isAffected("npm", null, { ranges: [{ type: "GIT" as const, repo: "x", events: [{ introduced: "0" }] }], versions: [] }).confidence).toBe("needs_review");
  });

  test("a ranged version whose lower bound is inside an open-ended affected range is confirmed", () => {
    const open = { ranges: [eco([{ introduced: "0" }, { fixed: "0.5.0" }, { introduced: "1.0.0" }])], versions: [] };
    for (const v of [">=1.0,<2", ">= 1.2.0", "^1.4.0", "~1.0", "1.x", "1.2.*", ">1.0.0 <3", "1.0.0 - 2.0.0", "^1.1 || ^2"]) {
      expect(isAffected("npm", v, open)).toMatchObject({ affected: true, confidence: "confirmed", fixedVersion: null, matchedRange: ">=1.0.0" });
    }
    expect(isAffected("PyPI", "~=1.4", open).confidence).toBe("confirmed");
    expect(isAffected("RubyGems", "~> 1.2", open).confidence).toBe("confirmed");
    // the range reaches below the open part, or has no lower bound: needs_review
    for (const v of [">=0.1", "^0.4", "<2", "*", "latest", "^0.1 || ^2", "[1.0,2.0)"]) {
      expect(isAffected("npm", v, open).confidence).toBe("needs_review");
    }
    // a range with an end is never confirmed for a ranged version
    expect(isAffected("npm", ">=1.0.0", lodash).confidence).toBe("needs_review");
  });

  test("garbage input never throws", () => {
    const bad = { ranges: [null, { type: "ECOSYSTEM", events: null }, { type: "SEMVER", events: [{}, { introduced: 5 }] }] as unknown as OsvRange[], versions: [null, 3] as unknown as string[] };
    expect(() => isAffected("npm", "1.0.0", bad)).not.toThrow();
    expect(() => isAffected("Nope", "1.0.0", lodash)).not.toThrow();
  });
});
