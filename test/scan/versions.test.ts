import { describe, expect, test } from "bun:test";
import type { VersionScheme } from "../../src/core/contracts.ts";
import type { SchemeId } from "../../src/core/ecosystems.ts";
import { CzujkaError } from "../../src/core/types.ts";
import {
  apk,
  dpkg,
  generic,
  getScheme,
  go,
  isGoPseudoVersion,
  maven,
  nuget,
  packagist,
  parsePackagist,
  pep440,
  rpm,
  rubygems,
  SCHEMES,
  schemeForEcosystem,
  semver,
  sortVersions,
} from "../../src/scan/versions/index.ts";

type Vector = readonly [string, string, -1 | 0 | 1];

/** Checks every vector both ways (antisymmetry): compare(a,b) == expected and compare(b,a) == -expected. */
function checkTable(scheme: VersionScheme, table: readonly Vector[]): void {
  for (const [a, b, want] of table) {
    expect([a, b, Math.sign(scheme.compare(a, b))]).toEqual([a, b, want]);
    expect([b, a, Math.sign(scheme.compare(b, a))]).toEqual([b, a, -want || 0]);
  }
}

/** Strictly ascending list: every earlier element is lower than every later one. */
function checkAscending(scheme: VersionScheme, list: readonly string[]): void {
  for (let i = 0; i < list.length; i++) {
    for (let j = i + 1; j < list.length; j++) {
      const a = list[i] as string;
      const b = list[j] as string;
      expect([a, b, Math.sign(scheme.compare(a, b))]).toEqual([a, b, -1]);
      expect([b, a, Math.sign(scheme.compare(b, a))]).toEqual([b, a, 1]);
    }
  }
}

/** Every pair in the group compares equal. */
function checkEqualGroup(scheme: VersionScheme, group: readonly string[]): void {
  for (const a of group) for (const b of group) expect([a, b, scheme.compare(a, b)]).toEqual([a, b, 0]);
}

function checkInvalid(scheme: VersionScheme, bad: readonly string[], good: string): void {
  for (const v of bad) {
    expect([v, scheme.parse(v)]).toEqual([v, null]);
    expect([v, scheme.valid(v)]).toEqual([v, false]);
    let err: unknown = null;
    try {
      scheme.compare(v, good);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(CzujkaError);
    expect((err as CzujkaError).code).toBe("version.unparsable");
    expect((err as CzujkaError).data).toEqual({ version: v, scheme: scheme.id });
    expect(() => scheme.compare(good, v)).toThrow(CzujkaError);
  }
  expect(scheme.valid(good)).toBe(true);
}

/** sortVersions restores an ascending list from a deterministic shuffle and drops invalid entries. */
function checkSort(scheme: VersionScheme, ascending: readonly string[], invalid: string): void {
  const shuffled: string[] = [];
  for (let i = 0; i < ascending.length; i++) {
    const k = i % 2 === 0 ? ascending.length - 1 - (i >> 1) : i >> 1;
    shuffled.push(ascending[k] as string);
  }
  shuffled.splice(1, 0, invalid);
  expect(sortVersions(scheme, shuffled)).toEqual([...ascending]);
  expect(sortVersions(scheme, [...ascending])).toEqual([...ascending]);
}

const LONG = `1.${"0".repeat(300)}`;

// ---------------------------------------------------------------- semver

describe("semver", () => {
  // https://semver.org/#spec-item-11
  const SPEC_ORDER = [
    "1.0.0-alpha",
    "1.0.0-alpha.1",
    "1.0.0-alpha.beta",
    "1.0.0-beta",
    "1.0.0-beta.2",
    "1.0.0-beta.11",
    "1.0.0-rc.1",
    "1.0.0",
    "2.0.0",
    "2.1.0",
    "2.1.1",
  ];

  // https://github.com/npm/node-semver/blob/main/test/fixtures/comparisons.js (first > second)
  // https://github.com/npm/node-semver/blob/main/test/fixtures/equality.js
  const TABLE: Vector[] = [
    ["0.0.0", "0.0.0-foo", 1],
    ["0.0.1", "0.0.0", 1],
    ["1.0.0", "0.9.9", 1],
    ["0.10.0", "0.9.0", 1],
    ["0.99.0", "0.10.0", 1],
    ["2.0.0", "1.2.3", 1],
    ["v0.0.0", "0.0.0-foo", 1],
    ["v0.0.1", "0.0.0", 1],
    ["1.2.3", "1.2.3-asdf", 1],
    ["1.2.3", "1.2.3-4", 1],
    ["1.2.3", "1.2.3-4-foo", 1],
    ["1.2.3-5-foo", "1.2.3-5", 1],
    ["1.2.3-5", "1.2.3-4", 1],
    ["1.2.3-5-foo", "1.2.3-5-Foo", 1],
    ["3.0.0", "2.7.2+asdf", 1],
    ["1.2.3-a.10", "1.2.3-a.5", 1],
    ["1.2.3-a.b", "1.2.3-a.5", 1],
    ["1.2.3-a.b", "1.2.3-a", 1],
    ["1.2.3-a.b.c.10.d.5", "1.2.3-a.b.c.5.d.100", 1],
    ["1.2.3-r2", "1.2.3-r100", 1],
    ["1.2.3-r100", "1.2.3-R2", 1],
    ["1.2.3", "v1.2.3", 0],
    ["1.2.3", "=1.2.3", 0],
    ["1.2.3", "v 1.2.3", 0],
    ["1.2.3", "= 1.2.3", 0],
    ["1.2.3-0", "v1.2.3-0", 0],
    ["1.2.3-beta+build", "1.2.3-beta+otherbuild", 0],
    ["1.2.3+build", "1.2.3+otherbuild", 0],
    [" v1.2.3+build", "1.2.3+otherbuild", 0],
    // lodash fix for CVE-2021-23337
    ["4.17.20", "4.17.21", -1],
    // Lenient forms: GitHub Actions refs and leading zeros.
    ["4", "4.0.0", 0],
    ["v4", "4.0.0", 0],
    ["v4.1", "4.1.0", 0],
    ["v4", "4.0.1", -1],
    ["01.02.03", "1.2.3", 0],
    ["1.2.3-alpha.01", "1.2.3-alpha.1", 0],
    // Huge numbers never overflow.
    [`1${"0".repeat(100)}.0.0`, `${"9".repeat(99)}.0.0`, 1],
  ];

  test("spec order", () => checkAscending(semver, SPEC_ORDER));
  test("vectors", () => checkTable(semver, TABLE));
  test("invalid", () =>
    checkInvalid(semver, ["", "   ", "abc", "1.2.3.4", "1.2.3-", "1.2.3+", "1..2", "1.2.3-a..b", "1.2.3 beta", "v", LONG], "1.2.3"));
  test("sort", () => checkSort(semver, SPEC_ORDER, "not-a-version"));
});

// ---------------------------------------------------------------- pep440

describe("pep440", () => {
  // https://github.com/pypa/packaging/blob/main/tests/test_version.py (VERSIONS, ascending)
  const ORDER = [
    "1.0.dev0",
    "1.0.dev456",
    "1.0.dev456+local",
    "1.0a0",
    "1.0a0.post0.dev0",
    "1.0a0.post0",
    "1.0a1.dev1",
    "1.0a1.dev1+local",
    "1.0a1",
    "1.0a1+local",
    "1.0b0",
    "1.0b1.dev456",
    "1.0b2",
    "1.0b2.post345.dev456",
    "1.0b2.post345",
    "1.0b2-346",
    "1.0rc0",
    "1.0rc1.dev1",
    "1.0c1",
    "1.0rc2",
    "1.0",
    "1.0.post0.dev0",
    "1.0.post0",
    "1.0.post456.dev34",
    "1.0.post456",
    "1.0.post456+local",
    "1.0.1.dev1",
    "1.0.1a1",
    "1.0.1",
    "1.0.1+local",
    "1.0.1.post1",
    "1.1.dev1",
    "1.2+a",
    "1.2+abc",
    "1.2+abcdef",
    "1.2+def",
    "1.2+0",
    "1.2+1",
    "1.2+1.abc",
    "1.2+1.1",
    "1.2+1.1.0",
    "1.2+2",
    "1.2+123",
    "1.2+123456",
    "1.2.r32+123456",
    "1.2.rev33+123456",
    "1!1.0.dev0",
    "1!1.0a1",
    "1!1.0",
    "1!1.0.post456",
    "1!1.2.rev33+123456",
  ];

  // https://github.com/pypa/packaging/blob/main/tests/test_version.py (test_normalized_versions)
  // https://peps.python.org/pep-0440/#normalization
  const TABLE: Vector[] = [
    ["1.0dev", "1.0.dev0", 0],
    ["1.0-DEV1", "1.0.dev1", 0],
    ["1.0.a", "1.0a0", 0],
    ["1.0-a1", "1.0a1", 0],
    ["1.0alpha", "1.0a0", 0],
    ["1.0Beta2", "1.0b2", 0],
    ["1.0C1", "1.0rc1", 0],
    ["1.0pre1", "1.0rc1", 0],
    ["1.0-preview_1", "1.0rc1", 0],
    ["1.0-1", "1.0.post1", 0],
    ["1.0.rev1", "1.0.post1", 0],
    ["1.0-r", "1.0.post0", 0],
    ["1.0post", "1.0.post0", 0],
    ["v1.0", "1.0", 0],
    ["  1.0\n", "1.0", 0],
    ["1.0.0", "1.0", 0],
    ["1.0.0.0.0", "1", 0],
    ["0!1.0", "1.0", 0],
    ["01.02", "1.2", 0],
    ["1.0+ubuntu-1", "1.0+ubuntu.1", 0],
    ["1.0+Local_5", "1.0+local.5", 0],
    // Epochs dominate.
    ["1!1.0", "2.0", 1],
    ["1!0.1", "9999.0", 1],
    ["2!1.0", "1!2.0", 1],
    // Common cases.
    ["2.31.0", "2.32.0", -1],
    ["1.26.17", "1.26.18", -1],
    ["3.0.0", "3.0.0rc1", 1],
    ["1.0.dev1", "1.0a1", -1],
    ["1.0.post1", "1.0.1", -1],
    ["1.0+local", "1.0", 1],
    ["1.0+local", "1.0.post0", -1],
    ["1.0+1", "1.0+a", 1],
    ["1.0+ABC", "1.0+abd", -1],
    [`1.${"9".repeat(60)}`, `1.1${"0".repeat(60)}`, -1],
  ];

  test("packaging order", () => checkAscending(pep440, ORDER));
  test("vectors", () => checkTable(pep440, TABLE));
  test("invalid", () =>
    checkInvalid(
      pep440,
      [
        "",
        "french toast",
        "1.0+a+",
        "1.0++",
        "1.0+_foobar",
        "1.0+foo&asd",
        "1.0+1+1",
        "1. 0",
        "1.0 a1",
        "٠١٢.٣",
        ".",
        "1..0",
        "1.0.",
        ".1.0",
        "1.0+İ",
        "1.0-",
        LONG,
      ],
      "1.0",
    ));
  test("sort", () => checkSort(pep440, ORDER, "nope nope"));
});

// ---------------------------------------------------------------- maven

describe("maven", () => {
  // https://github.com/apache/maven/blob/maven-3.9.9/maven-artifact/src/test/java/org/apache/maven/artifact/versioning/ComparableVersionTest.java
  const VERSIONS_QUALIFIER = [
    "1-alpha2snapshot",
    "1-alpha2",
    "1-alpha-123",
    "1-beta-2",
    "1-beta123",
    "1-m2",
    "1-m11",
    "1-rc",
    "1-cr2",
    "1-rc123",
    "1-SNAPSHOT",
    "1",
    "1-sp",
    "1-sp2",
    "1-sp123",
    "1-abc",
    "1-def",
    "1-pom-1",
    "1-1-snapshot",
    "1-1",
    "1-2",
    "1-123",
  ];
  const VERSIONS_NUMBER = [
    "2.0", "2.0.a", "2-1", "2.0.2", "2.0.123", "2.1.0", "2.1-a", "2.1b", "2.1-c", "2.1-1", "2.1.0.1", "2.2",
    "2.123", "11.a2", "11.a11", "11.b2", "11.b11", "11.m2", "11.m11", "11", "11.a", "11b", "11c", "11m",
  ];

  // Same file: testVersionsEqual, testMng7644.
  const EQUAL: Array<[string, string]> = [
    ["1", "1"],
    ["1", "1.0"],
    ["1", "1.0.0"],
    ["1.0", "1.0.0"],
    ["1", "1-0"],
    ["1", "1.0-0"],
    ["1.0", "1.0-0"],
    ["1a", "1-a"],
    ["1a", "1.0-a"],
    ["1a", "1.0.0-a"],
    ["1.0a", "1-a"],
    ["1.0.0a", "1-a"],
    ["1x", "1-x"],
    ["1x", "1.0-x"],
    ["1x", "1.0.0-x"],
    ["1.0x", "1-x"],
    ["1.0.0x", "1-x"],
    ["1ga", "1"],
    ["1release", "1"],
    ["1final", "1"],
    ["1cr", "1rc"],
    ["1a1", "1-alpha-1"],
    ["1b2", "1-beta-2"],
    ["1m3", "1-milestone-3"],
    ["1X", "1x"],
    ["1A", "1a"],
    ["1B", "1b"],
    ["1M", "1m"],
    ["1Ga", "1"],
    ["1GA", "1"],
    ["1RELEASE", "1"],
    ["1RELeaSE", "1"],
    ["1Final", "1"],
    ["1FINAL", "1"],
    ["1Cr", "1Rc"],
    ["1cR", "1rC"],
    ["1m3", "1Milestone3"],
    ["1m3", "1MILESTONE3"],
    ["1-abcdefghijklmnopqrstuvwxyz", "1-ABCDEFGHIJKLMNOPQRSTUVWXYZ"],
    ["2-abc", "2.0.abc"],
    ["2-abc", "2.0.0.abc"],
    ["2-RC", "2.0.RC"],
    ["2-m", "2.0.0.m"],
    ["0000000000000000001", "1"],
    ["0000000000000000000", "0"],
    ["000000001", "01"],
  ];

  // Same file: testVersionComparing, testMng5568, testMng6572, testMng6964, testMng7644 (a < b).
  const LESS: Array<[string, string]> = [
    ["1", "2"],
    ["1.5", "2"],
    ["1", "2.5"],
    ["1.0", "1.1"],
    ["1.1", "1.2"],
    ["1.0.0", "1.1"],
    ["1.0.1", "1.1"],
    ["1.1", "1.2.0"],
    ["1.0-alpha-1", "1.0"],
    ["1.0-alpha-1", "1.0-alpha-2"],
    ["1.0-alpha-1", "1.0-beta-1"],
    ["1.0-beta-1", "1.0-SNAPSHOT"],
    ["1.0-SNAPSHOT", "1.0"],
    ["1.0-alpha-1-SNAPSHOT", "1.0-alpha-1"],
    ["1.0", "1.0-1"],
    ["1.0-1", "1.0-2"],
    ["1.0.0", "1.0-1"],
    ["2.0-1", "2.0.1"],
    ["2.0.1-klm", "2.0.1-lmn"],
    ["2.0.1", "2.0.1-xyz"],
    ["2.0.1", "2.0.1-123"],
    ["2.0.1-xyz", "2.0.1-123"],
    ["6.1.0rc3", "6.1.0"],
    ["6.1.0rc3", "6.1H.5-beta"],
    ["6.1.0", "6.1H.5-beta"],
    ["20190126.230843", "1234567890.12345"],
    ["1234567890.12345", "123456789012345.1H.5-beta"],
    ["123456789012345.1H.5-beta", "12345678901234567890.1H.5-beta"],
    ["20190126.230843", "12345678901234567890.1H.5-beta"],
    ["1-0.alpha", "1"],
    ["1-0.beta", "1"],
    ["1-0.alpha", "1-0.beta"],
    ["1.0.0.abc1", "1.0.0-abc2"],
    ["1.0.0.alpha1", "1.0.0-alpha2"],
    ["1.0.0.a1", "1.0.0-a2"],
    ["1.0.0.RC1", "1.0.0-RC2"],
    ["1.0.0.m1", "1.0.0-m2"],
  ];

  // log4j-core (CVE-2021-44228 and follow-ups), https://logging.apache.org/log4j/2.x/security.html
  const LOG4J = ["2.0-alpha1", "2.0-beta9", "2.0-rc1", "2.0-rc2", "2.0", "2.3.1", "2.12.2", "2.12.4", "2.14.1", "2.15.0", "2.16.0", "2.17.1"];

  test("VERSIONS_QUALIFIER", () => checkAscending(maven, VERSIONS_QUALIFIER));
  test("VERSIONS_NUMBER", () => checkAscending(maven, VERSIONS_NUMBER));
  test("equal", () => checkTable(maven, EQUAL.map(([a, b]) => [a, b, 0] as const)));
  test("ordered pairs", () => checkTable(maven, LESS.map(([a, b]) => [a, b, -1] as const)));
  test("log4j-core", () => {
    checkAscending(maven, LOG4J);
    checkTable(maven, [["2.14.1", "2.15.0", -1], ["2.15.0", "2.15.0", 0], ["2.17.1", "2.17.1.Final", 0]]);
  });
  test("leading zeros", () => {
    const ones = Array.from({ length: 19 }, (_, i) => `${"0".repeat(i)}1`);
    checkEqualGroup(maven, ones);
  });
  test("invalid", () => checkInvalid(maven, ["", "  ", "1.0 beta", "1.0\t1", "1\u0000", LONG], "1.0"));
  test("sort", () => checkSort(maven, VERSIONS_QUALIFIER, ""));
});

// ---------------------------------------------------------------- rubygems

describe("rubygems", () => {
  // https://github.com/rubygems/rubygems/blob/master/test/rubygems/test_gem_version.rb (test_spaceship and others)
  const TABLE: Vector[] = [
    ["1.0", "1.0.0", 0],
    ["1.0", "1.0.a", 1],
    ["1.8.2", "0.0.0", 1],
    ["1.8.2", "1.8.2.a", 1],
    ["1.8.2.b", "1.8.2.a", 1],
    ["1.8.2.a", "1.8.2", -1],
    ["1.8.2.a10", "1.8.2.a9", 1],
    ["0.beta.1", "0.0.beta.1", 0],
    ["0.0.beta", "0.0.beta.1", -1],
    ["0.0.beta", "0.beta.1", -1],
    ["5.a", "5.0.0.rc2", -1],
    ["5.x", "5.0.0.rc2", 1],
    ["1.0.0-rc1", "1.0.0.pre.rc1", 0],
    ["1.0.0-rc1", "1.0.0", -1],
    ["2.0.0.rc1", "2.0.0", -1],
    ["3.2.0.beta", "3.2.0.rc1", -1],
    ["1.9", "1.10", -1],
    ["1.0.0.1", "1.0.0", 1],
    ["7.0.8.1", "7.0.8", 1],
    ["6.1.7.3", "6.1.7.4", -1],
    ["1.0.0.alpha", "1.0.0.pre", -1],
    ["1.0.0.A", "1.0.0.a", -1],
    [" 1.2.3 ", "1.2.3", 0],
    ["1.2.3a", "1.2.3", -1],
  ];
  const ORDER = ["0.9", "1.0.a", "1.0.b1", "1.0.rc1", "1.0", "1.0.1", "1.1", "1.10", "2.0.0.pre.1", "2.0.0"];

  test("vectors", () => checkTable(rubygems, TABLE));
  test("order", () => checkAscending(rubygems, ORDER));
  test("invalid", () => checkInvalid(rubygems, ["", "junk", "1.0\n2.0", "1..2", "1.0-", "-1", "1.2.3 4", ".1", LONG], "1.0"));
  test("sort", () => checkSort(rubygems, ORDER, "junk"));
});

// ---------------------------------------------------------------- packagist

describe("packagist", () => {
  // https://github.com/composer/semver/blob/main/tests/VersionParserTest.php (successfulNormalizedVersions)
  const NORMALIZED: Array<[string, string]> = [
    ["1.0.0", "1.0.0.0"],
    ["1.2.3.4", "1.2.3.4"],
    ["1.0.0RC1dev", "1.0.0.0-RC1-dev"],
    ["1.0.0-rC15-dev", "1.0.0.0-RC15-dev"],
    ["1.0.0.RC.15-dev", "1.0.0.0-RC15-dev"],
    ["1.0.0-rc1", "1.0.0.0-RC1"],
    ["1.0.0.pl3-dev", "1.0.0.0-patch3-dev"],
    ["1.0-dev", "1.0.0.0-dev"],
    ["0", "0.0.0.0"],
    ["10.4.13-beta", "10.4.13.0-beta"],
    ["10.4.13beta2", "10.4.13.0-beta2"],
    ["10.4.13beta.2", "10.4.13.0-beta2"],
    ["v1.13.11-beta.0", "1.13.11.0-beta0"],
    ["10.4.13-b", "10.4.13.0-beta"],
    ["10.4.13-b5", "10.4.13.0-beta5"],
    ["v1.0.0", "1.0.0.0"],
    ["v20100102", "20100102"],
    ["2010.01", "2010.01.0.0"], // y.m parses as classical
    ["2010.01.02", "2010.01.02.0"],
    ["2010.01.02", "2010.01.02.0"],
    ["2010-01-02.5", "2010.01.02.5"],
    ["20100102-203040", "20100102.203040"],
    ["1.0.0+foo", "1.0.0.0"],
    ["1.0.0-alpha.3.1+foo/-bar", "1.0.0.0-alpha3.1"],
    ["1.0.0@beta", "1.0.0.0"],
    ["1.0.0-stable", "1.0.0.0"],
  ];

  // https://github.com/composer/semver/blob/main/tests/ComparatorTest.php and PHP version_compare() semantics
  // (https://www.php.net/manual/en/function.version-compare.php): dev < alpha < beta < RC < stable < patch.
  const ORDER = [
    "1.0.0-dev",
    "1.0.0-alpha",
    "1.0.0-alpha1",
    "1.0.0-alpha2",
    "1.0.0-beta1-dev",
    "1.0.0-beta1",
    "1.0.0-beta2",
    "1.0.0-RC1",
    "1.0.0-RC9",
    "1.0.0-RC10",
    "1.0.0",
    "1.0.0-patch1",
    "1.0.0-pl2",
    "1.0.1",
    "1.24.0",
    "1.25.0",
    "1.26.0",
  ];
  const TABLE: Vector[] = [
    ["1.25.0", "1.24.0", 1],
    ["1.25.0", "1.25.0", 0],
    ["1.25.0", "1.26.0", -1],
    ["1.0.0", "v1.0", 0],
    ["1.0.0", "1.0.0.0", 0],
    ["1.0.0", "1.0.0+build", 0],
    ["1.0.0-b2", "1.0.0beta2", 0],
    ["1.0.0-b2", "1.0.0-beta.2", 0],
    ["1.0.0-RC1", "1.0.0rc1", 0],
    ["1.0.0-p1", "1.0.0-patch1", 0],
    ["2.4.9", "2.4.10", -1],
    ["10.48.4", "10.48.29", -1],
    ["5.4.0-beta1", "5.4.0", -1],
    ["2010-01-02", "2010.01.03", -1],
  ];

  test("normalisation", () => {
    for (const [input, want] of NORMALIZED) expect([input, parsePackagist(input)?.normalized]).toEqual([input, want]);
  });
  test("order", () => checkAscending(packagist, ORDER));
  test("vectors", () => checkTable(packagist, TABLE));
  test("invalid", () =>
    checkInvalid(packagist, ["", "dev-master", "1.x-dev", "1.0.x-dev", "master", "1.0.0 as 2.0", "foo", "1.0.0.0.0", "1.0.0-gamma", LONG], "1.0.0"));
  test("sort", () => checkSort(packagist, ORDER, "dev-main"));
});

// ---------------------------------------------------------------- nuget

describe("nuget", () => {
  // https://learn.microsoft.com/en-us/nuget/concepts/package-versioning#normalized-version-numbers
  // https://learn.microsoft.com/en-us/nuget/concepts/package-versioning#pre-release-versions (listed there descending)
  const ORDER = ["1.0.1-aaa", "1.0.1-alpha", "1.0.1-alpha10", "1.0.1-alpha2", "1.0.1-beta", "1.0.1-open", "1.0.1-rc", "1.0.1-zzz", "1.0.1"];
  const TABLE: Vector[] = [
    ["1.0", "1.0.0", 0],
    ["1.0", "1.0.0.0", 0],
    ["1", "1.0.0.0", 0],
    ["1.00", "1.0.0", 0],
    ["1.01.1", "1.1.1", 0],
    ["1.0.0.0", "1.0.0.1", -1],
    ["1.0.0-alpha", "1.0.0-Beta", -1],
    ["1.0.0-alpha", "1.0.0-ALPHA", 0],
    ["1.0.0-beta+meta", "1.0.0-beta", 0],
    ["1.0.0+meta", "1.0.0+other", 0],
    ["1.0.0-alpha.1", "1.0.0-alpha.beta", -1],
    ["1.0.0-beta.2", "1.0.0-beta.11", -1],
    ["1.0.0-rc.1", "1.0.0", -1],
    ["1.0.0.1-beta", "1.0.0.1", -1],
    ["1.0.0.1-beta", "1.0.0", 1],
    ["12.0.3", "13.0.1", -1],
    ["6.0.0-preview.1", "6.0.0-rc.1", -1],
    ["4.7.2", "4.7.10", -1],
  ];

  test("documented pre-release order", () => checkAscending(nuget, ORDER));
  test("vectors", () => checkTable(nuget, TABLE));
  test("invalid", () => checkInvalid(nuget, ["", "abc", "1.0.0.0.0", "v1.0", "1.0.0-", "1.0.0-beta..1", "1.0.0+", ".1", LONG], "1.0.0"));
  test("sort", () => checkSort(nuget, ORDER, "x.y"));
});

// ---------------------------------------------------------------- go

describe("go", () => {
  // https://github.com/golang/mod/blob/master/semver/semver_test.go (tests, ascending)
  const ORDER = [
    "v1.0.0-alpha",
    "v1.0.0-alpha.1",
    "v1.0.0-alpha.beta",
    "v1.0.0-beta",
    "v1.0.0-beta.2",
    "v1.0.0-beta.11",
    "v1.0.0-rc.1",
    "v1.0.0",
    "v1.2.3-456",
    "v1.2.3-456.789",
    "v1.2.3-456-789",
    "v1.2.3-456a",
    "v1.2.3-pre",
    "v1.2.3-pre.1",
    "v1.2.3-zzz",
    "v1.2.3",
  ];
  const TABLE: Vector[] = [
    ["v1", "v1.0.0", 0],
    ["v1.0", "v1.0.0", 0],
    ["v1.2", "v1.2.0", 0],
    ["v1.2.3-pre", "v1.2.3-pre+meta", 0],
    ["v1.2.3", "v1.2.3+meta", 0],
    ["v1.2.3", "v1.2.3+meta-pre.sha.256a", 0],
    ["1.2.3", "v1.2.3", 0],
    // +incompatible is build metadata.
    ["v2.0.0+incompatible", "v2.0.0", 0],
    ["v2.0.1+incompatible", "v2.0.0+incompatible", 1],
    // Pseudo-versions, https://go.dev/ref/mod#pseudo-versions
    ["v0.0.0-20191109021931-daa7c04131f5", "v0.0.0", -1],
    ["v0.0.0-20191109021931-daa7c04131f5", "v0.0.0-20200101000000-aaaaaaaaaaaa", -1],
    ["v1.2.3", "v1.2.4-0.20191109021931-daa7c04131f5", -1],
    ["v1.2.4-0.20191109021931-daa7c04131f5", "v1.2.4", -1],
    ["v1.2.4-0.20191109021931-daa7c04131f5", "v1.2.4-alpha", -1],
    ["v1.2.4-pre", "v1.2.4-pre.0.20191109021931-daa7c04131f5", -1],
    ["v1.2.4-pre.0.20191109021931-daa7c04131f5", "v1.2.4-pre.1", -1],
    ["v1.2.4-pre.0.20191109021931-daa7c04131f5", "v1.2.4", -1],
    ["v0.17.0", "v0.18.0", -1],
  ];

  test("x/mod order", () => checkAscending(go, ORDER));
  test("vectors", () => checkTable(go, TABLE));
  test("pseudo-versions", () => {
    expect(isGoPseudoVersion("v0.0.0-20191109021931-daa7c04131f5")).toBe(true);
    expect(isGoPseudoVersion("v1.2.4-0.20191109021931-daa7c04131f5")).toBe(true);
    expect(isGoPseudoVersion("v1.2.4-pre.0.20191109021931-daa7c04131f5")).toBe(true);
    expect(isGoPseudoVersion("v1.2.3")).toBe(false);
    expect(isGoPseudoVersion("v1.2.3-pre")).toBe(false);
  });
  test("invalid", () =>
    checkInvalid(go, ["", "bad", "v1-alpha.beta.gamma", "v1-pre", "v1+meta", "v1.2-pre", "v1.2+meta", "v01.2.3", "v1.2.3-01", "v1.2.3-", "v1.2.3.4", LONG], "v1.2.3"));
  test("sort", () => checkSort(go, ORDER, "v1-pre"));
});

// ---------------------------------------------------------------- dpkg

describe("dpkg", () => {
  // https://www.debian.org/doc/debian-policy/ch-controlfields.html#version ("~~ < ~~a < ~ < (empty) < a")
  const POLICY = ["1.0~~", "1.0~~a", "1.0~", "1.0", "1.0a"];
  // https://git.dpkg.org/cgit/dpkg/dpkg.git/tree/lib/dpkg/t/t-version.c and Debian security tracker versions.
  const TABLE: Vector[] = [
    ["0-0", "0-00", 0],
    ["00-0", "0-0", 0],
    ["1:2-3", "1:2-3", 0],
    ["0:0-0", "1:0-0", -1],
    ["a-0", "b-0", -1],
    ["0-a", "0-b", -1],
    ["1.0~rc1", "1.0", -1],
    ["1.0~rc1", "1.0~rc2", -1],
    ["1:0.1", "2.0", 1],
    ["2:1.0", "1:9.9", 1],
    ["0:1.0", "1.0", 0],
    ["2.30-1", "2.30-1+deb12u1", -1],
    ["1.0-1", "1.0-1ubuntu1", -1],
    ["1.0-1ubuntu1", "1.0-2", -1],
    ["1.0-1~bpo12+1", "1.0-1", -1],
    ["1.0-0", "1.0", 0],
    ["1.0+dfsg-1", "1.0-1", 1],
    ["1.0.1", "1.0+dfsg", 1],
    ["1.0a", "1.0+", -1],
    ["1.10", "1.9", 1],
    ["1.002", "1.2", 0],
    ["7.4.052-1ubuntu3", "7.4.052-1ubuntu3.1", -1],
    ["1.0-1-1", "1.0-2", 1],
    ["3.0.11-1~deb12u2", "3.0.13-1~deb12u1", -1],
    ["2.36-9+deb12u4", "2.36-9+deb12u10", -1],
    ["1:1.2.13.dfsg-1", "1:1.2.13.dfsg-1+b1", -1],
    [`1.${"9".repeat(80)}`, `1.1${"0".repeat(80)}`, -1],
  ];

  test("policy tilde order", () => checkAscending(dpkg, POLICY));
  test("vectors", () => checkTable(dpkg, TABLE));
  test("invalid", () => checkInvalid(dpkg, ["", "a:1.0", ":1.0", "1.0-", "1:", "1.0 1", "1.0_1", "1.0:1", "1.0-1:2", LONG], "1.0-1"));
  test("sort", () => checkSort(dpkg, ["1.0~rc1-1", "1.0-1", "1.0-1+deb12u1", "1.0-2", "1.1-1", "1:0.1-1"], "1.0 junk"));
});

// ---------------------------------------------------------------- apk

describe("apk", () => {
  // https://wiki.alpinelinux.org/wiki/APKBUILD_Reference#pkgver and apk-tools src/version.c
  const ORDER = [
    "1.0_alpha1",
    "1.0_alpha2",
    "1.0_beta1",
    "1.0_pre1",
    "1.0_rc1",
    "1.0",
    "1.0-r1",
    "1.0-r2",
    "1.0_cvs1",
    "1.0_svn1",
    "1.0_git20240101",
    "1.0_hg1",
    "1.0_p1",
    "1.0_p2",
    "1.0a",
    "1.0b",
    "1.0.1",
    "1.2",
  ];
  const TABLE: Vector[] = [
    ["2.34", "0.1.0_alpha", 1],
    ["1.0-r0", "1.0", 1],
    ["1.2.3-r10", "1.2.3-r9", 1],
    ["1.2_rc1-r3", "1.2-r0", -1],
    ["1.01", "1.1", -1],
    ["1.01", "1.010", -1],
    ["1.0~abc", "1.0", 1],
    ["1.0~abc", "1.0~abd", -1],
    ["3.1.4-r0", "3.1.4-r1", -1],
    ["3.1.4-r1", "3.1.5-r0", -1],
    ["1.36.1-r2", "1.36.1-r15", -1],
    ["1.2a", "1.2.1", -1],
    ["1.0", "1.0", 0],
    ["1.0_p1", "1.0-r1", 1],
  ];

  test("order", () => checkAscending(apk, ORDER));
  test("vectors", () => checkTable(apk, TABLE));
  test("invalid", () =>
    checkInvalid(apk, ["", "a1.0", "1.0-r", "1.0_foo", "1.0-1", "1.0A", "1.0_", "1.0~", "1.0_alpha.1", "1.0-r1-r2", "1.0ab", LONG], "1.0-r0"));
  test("sort", () => checkSort(apk, ORDER, "bad"));
});

// ---------------------------------------------------------------- rpm

describe("rpm", () => {
  // https://github.com/rpm-software-management/rpm/blob/master/tests/rpmvercmp.at
  const RPMVERCMP: Vector[] = [
    ["1.0", "1.0", 0],
    ["1.0", "2.0", -1],
    ["2.0.1", "2.0.1", 0],
    ["2.0", "2.0.1", -1],
    ["2.0.1a", "2.0.1a", 0],
    ["2.0.1a", "2.0.1", 1],
    ["5.5p1", "5.5p1", 0],
    ["5.5p1", "5.5p2", -1],
    ["5.5p10", "5.5p10", 0],
    ["5.5p1", "5.5p10", -1],
    ["10xyz", "10.1xyz", -1],
    ["xyz10", "xyz10", 0],
    ["xyz10", "xyz10.1", -1],
    ["xyz.4", "xyz.4", 0],
    ["xyz.4", "8", -1],
    ["xyz.4", "2", -1],
    ["5.5p2", "5.6p1", -1],
    ["5.6p1", "6.5p1", -1],
    ["6.0.rc1", "6.0", 1],
    ["10b2", "10a1", 1],
    ["10a2", "10b2", -1],
    ["1.0aa", "1.0aa", 0],
    ["1.0a", "1.0aa", -1],
    ["10.0001", "10.0001", 0],
    ["10.0001", "10.1", 0],
    ["10.0001", "10.0039", -1],
    ["4.999.9", "5.0", -1],
    ["20101121", "20101121", 0],
    ["20101121", "20101122", -1],
    ["2_0", "2_0", 0],
    ["2.0", "2_0", 0],
    ["a", "a", 0],
    ["a+", "a+", 0],
    ["a+", "a_", 0],
    ["+a", "+a", 0],
    ["+a", "_a", 0],
    ["+_", "+_", 0],
    ["_+", "+_", 0],
    ["_+", "_+", 0],
    ["+", "_", 0],
    ["1.0~rc1", "1.0~rc1", 0],
    ["1.0~rc1", "1.0", -1],
    ["1.0~rc1", "1.0~rc2", -1],
    ["1.0~rc1~git123", "1.0~rc1~git123", 0],
    ["1.0~rc1~git123", "1.0~rc1", -1],
    ["1.0^", "1.0^", 0],
    ["1.0^", "1.0", 1],
    ["1.0^git1", "1.0^git1", 0],
    ["1.0^git1", "1.0", 1],
    ["1.0^git1", "1.0^git2", -1],
    ["1.0^git1", "1.01", -1],
    ["1.0^20160101", "1.0^20160101", 0],
    ["1.0^20160101", "1.0.1", -1],
    ["1.0^20160101^git1", "1.0^20160101^git1", 0],
    ["1.0^20160102", "1.0^20160101^git1", 1],
    ["1.0~rc1^git1", "1.0~rc1^git1", 0],
    ["1.0~rc1^git1", "1.0~rc1", 1],
    ["1.0^git1~pre", "1.0^git1~pre", 0],
    ["1.0^git1", "1.0^git1~pre", 1],
  ];
  // EVR handling: epoch, then version, then release (after the last hyphen).
  const EVR: Vector[] = [
    ["1:1.0-1", "2.0-1", 1],
    ["0:1.0-1", "1.0-1", 0],
    ["1.0-1", "1.0-2", -1],
    ["1.0-1.el8", "1.0-1.el9", -1],
    ["1.0", "1.0-1", -1],
    ["2.17-326.el7_9", "2.17-326.el7_9.3", -1],
    ["3.0.7-25.el9_3", "3.0.7-27.el9", -1],
    ["1.1.1k-12.el8_9", "1.1.1k-9.el8_7", 1],
    [":1.0-1", "0:1.0-1", 0],
  ];

  test("rpmvercmp.at", () => checkTable(rpm, RPMVERCMP));
  test("epoch-version-release", () => checkTable(rpm, EVR));
  test("invalid", () => checkInvalid(rpm, ["", "1.0-", "-1", "1.0 1", "a:1.0", "1.0>=2", LONG], "1.0-1"));
  test("sort", () => checkSort(rpm, ["1.0~rc1-1", "1.0-1", "1.0-1.el9", "1.0^git1-1", "1.0.1-1", "1:0.1-1"], "1.0 junk"));
});

// ---------------------------------------------------------------- generic

describe("generic", () => {
  // Own scheme (src/scan/versions/generic.ts); Hackage and CRAN style versions.
  const TABLE: Vector[] = [
    ["1.0", "1", 0],
    ["1.0.0", "v1", 0],
    ["1.10", "1.9", 1],
    ["1.0-beta", "1.0", -1],
    ["1.0a", "1.0", -1],
    ["1.0", "1.0.1", -1],
    ["1.0.a", "1.0.0.1", -1],
    ["1.2.3.4", "1.2.3.10", -1],
    ["1.0-10", "1.0-9", 1],
    ["ALPHA", "alpha", 0],
    ["2.0RC1", "2.0", -1],
    ["2.0rc1", "2.0rc2", -1],
    ["1_2", "1.2", 0],
    ["r10", "r9", 1],
    [`1.${"9".repeat(80)}`, `1.1${"0".repeat(80)}`, -1],
  ];
  const ORDER = ["0.9", "1.0-alpha", "1.0-beta", "1.0", "1.0.1", "1.1", "1.10", "2"];

  test("vectors", () => checkTable(generic, TABLE));
  test("order", () => checkAscending(generic, ORDER));
  test("invalid", () => checkInvalid(generic, ["", "...", "---", " ", LONG], "1.0"));
  test("sort", () => checkSort(generic, ORDER, "..."));
});

// ---------------------------------------------------------------- registry

describe("index", () => {
  const IDS: SchemeId[] = ["semver", "pep440", "maven", "rubygems", "packagist", "nuget", "go", "dpkg", "apk", "rpm", "generic"];

  test("SCHEMES and getScheme cover every scheme id", () => {
    expect(Object.keys(SCHEMES).sort()).toEqual([...IDS].sort());
    for (const id of IDS) {
      expect(SCHEMES[id].id).toBe(id);
      expect(getScheme(id)).toBe(SCHEMES[id]);
    }
  });

  test("schemeForEcosystem", () => {
    expect(schemeForEcosystem("npm")).toBe(semver);
    expect(schemeForEcosystem("PyPI")).toBe(pep440);
    expect(schemeForEcosystem("pip")).toBe(pep440);
    expect(schemeForEcosystem("Maven")).toBe(maven);
    expect(schemeForEcosystem("Debian:12")).toBe(dpkg);
    expect(schemeForEcosystem("Alpine:v3.19")).toBe(apk);
    expect(schemeForEcosystem("Red Hat")).toBe(rpm);
    expect(schemeForEcosystem("Go")).toBe(go);
    expect(schemeForEcosystem("GitHub Actions")).toBe(semver);
    expect(schemeForEcosystem("Hackage")).toBe(generic);
    expect(schemeForEcosystem("no-such-ecosystem")).toBe(generic);
  });

  test("every scheme rejects oversized and non-string input", () => {
    for (const s of Object.values(SCHEMES)) {
      expect(s.valid(LONG)).toBe(false);
      expect(s.parse(undefined as unknown as string)).toBeNull();
      expect(s.valid(42 as unknown as string)).toBe(false);
    }
  });

  test("pathological input stays fast", () => {
    const evil = ["1".repeat(256), `${"1.".repeat(127)}1`, `${"a-".repeat(127)}a`, `1${"-1".repeat(127)}`, `${"0".repeat(255)}1`];
    const t0 = performance.now();
    for (const s of Object.values(SCHEMES)) {
      for (const a of evil) {
        for (const b of evil) if (s.valid(a) && s.valid(b)) s.compare(a, b);
      }
    }
    expect(performance.now() - t0).toBeLessThan(2000);
  });
});
