// Look-alike package names (typosquatting hints): rules, known historical squats, legitimate pairs, PEP 503,
// privacy of names known only from projects, the database-backed index, check_packages and speed.

import { describe, expect, test } from "bun:test";
import { compareForm, LookalikeIndex, NameSet, osa, skeleton, splitName, type NameEntry } from "../../src/engine/lookalike.ts";
import { lookalikeView, noteCodes, packageView } from "../../src/mcp/views.ts";
import type { PackageCheck } from "../../src/core/types.ts";
import { addAdvisory, harness, range } from "./helpers.ts";

const adv = (name: string, good = 5): NameEntry => ({ name, good, eol: false, projects: 0, projectsDirect: 0 });
const proj = (name: string, projects = 1, projectsDirect = 1): NameEntry => ({ name, good: 0, eol: false, projects, projectsDirect });

const NPM = new NameSet("npm", [
  adv("cross-env"),
  adv("electron", 79),
  adv("react"),
  adv("preact", 2),
  adv("lodash", 10),
  adv("express"),
  adv("request", 2),
  adv("axios"),
  adv("@types/node", 3),
  adv("@babel/core", 4),
  adv("@angular/core", 30),
  adv("@vitejs/plugin-react", 3),
  adv("event-stream", 2),
  adv("node-fetch", 6),
  adv("colors", 3),
  adv("ua-parser-js", 4),
  adv("jsonwebtoken", 6),
  adv("babel-core", 1), // known, not a target
]);

const PYPI = new NameSet("PyPI", [
  adv("python-dateutil"),
  adv("jellyfish"),
  adv("colorama"),
  adv("pyyaml", 8),
  adv("requests", 16),
  adv("urllib3", 44),
  adv("django", 324),
  adv("flask"),
  adv("beautifulsoup4", 3),
  adv("Foo_Bar", 3),
  adv("request", 1), // known, not a target
]);

describe("known historical squats fire", () => {
  const cases: Array<[NameSet, string, string]> = [
    [NPM, "crossenv", "cross-env"],
    [NPM, "cross.env", "cross-env"],
    [NPM, "electorn", "electron"],
    [NPM, "loadsh", "lodash"],
    [NPM, "lodahs", "lodash"],
    [NPM, "axois", "axios"],
    [NPM, "expres", "express"],
    [NPM, "jsonwebtokens", "jsonwebtoken"],
    [NPM, "types-node", "@types/node"],
    [NPM, "babelcore", "@babel/core"],
    [NPM, "@angulr/core", "@angular/core"],
    [NPM, "plugin-react", "@vitejs/plugin-react"],
    [NPM, "node-lodash", "lodash"],
    [NPM, "lodash-js", "lodash"],
    [NPM, "@lodash-official/lodash", "lodash"],
    [NPM, "1odash", "lodash"],
    [NPM, "еxpress", "express"], // Cyrillic е
    [PYPI, "python3-dateutil", "python-dateutil"],
    [PYPI, "jeIlyfish", "jellyfish"],
    [PYPI, "colourama", "colorama"],
    [PYPI, "loadyaml", "pyyaml"],
    [PYPI, "reqeusts", "requests"],
    [PYPI, "djnago", "django"],
    [PYPI, "urlib3", "urllib3"],
    [PYPI, "dateutil-python", "python-dateutil"],
    [PYPI, "foobar", "foo-bar"],
  ];
  for (const [set, name, want] of cases) {
    test(`${set.ecosystem} ${name} -> ${want}`, () => {
      const hit = set.check(name);
      expect(hit?.name).toBe(want);
    });
  }

  test("rules are named", () => {
    expect(NPM.check("crossenv")?.rule).toBe("separator");
    expect(NPM.check("electorn")).toMatchObject({ rule: "edit", distance: 1 });
    expect(NPM.check("types-node")?.rule).toBe("scope");
    expect(NPM.check("еxpress")?.rule).toBe("homoglyph");
    expect(NPM.check("lodash-js")?.rule).toBe("affix");
    expect(PYPI.check("loadyaml")?.rule).toBe("affix");
  });

  test("distance 2 only for long names", () => {
    expect(NPM.check("jsonwebtkoenz")).toMatchObject({ name: "jsonwebtoken", rule: "edit", distance: 2 });
    // short names: two edits are a different word
    expect(NPM.check("exprxsx")).toBeNull();
  });
});

describe("legitimate names stay quiet", () => {
  test("known names are never questioned", () => {
    for (const n of ["react", "preact", "lodash", "request", "babel-core", "@types/node", "electron"]) expect(NPM.check(n)).toBeNull();
    for (const n of ["requests", "request", "django", "pyyaml"]) expect(PYPI.check(n)).toBeNull();
    // the old BeautifulSoup 3 package: a version digit is not a squat
    expect(PYPI.check("beautifulsoup")).toBeNull();
  });

  test("PEP 503: Foo_Bar, foo-bar and FOO.bar are one PyPI package, never a typo", () => {
    expect(PYPI.check("foo-bar")).toBeNull();
    expect(PYPI.check("FOO.bar")).toBeNull();
    expect(PYPI.check("foo__bar")).toBeNull();
    expect(PYPI.check("Python_DateUtil")).toBeNull();
  });

  test("crates.io: - and _ are one crate", () => {
    const set = new NameSet("crates.io", [adv("serde_json", 3), adv("tokio", 4)]);
    expect(set.check("serde-json")).toBeNull();
    expect(set.check("serde_jsno")?.name).toBe("serde_json");
  });

  test("allow pairs and the same namespace", () => {
    const set = new NameSet("npm", [adv("react"), adv("@angular/core", 5)]);
    expect(set.check("preact")).toBeNull(); // allow pair, even when preact is missing from the data
    expect(set.check("@angular/code")).toBeNull(); // the scope owner published both
    expect(set.check("@types/react")).toBeNull(); // @types mirrors unscoped names
  });

  test("short names and versioned forks", () => {
    const set = new NameSet("npm", [adv("ms"), adv("qs"), adv("vue"), adv("webpack")]);
    expect(set.check("ws")).toBeNull();
    expect(set.check("vuex")).toBeNull();
    expect(set.check("webpack4")).toBeNull();
  });

  test("a name with one advisory is known but not a target; malicious-only names are neither", () => {
    const set = new NameSet("npm", [adv("tiny-lib", 1), { name: "crossenv", good: 0, eol: false, projects: 0, projectsDirect: 0 }, adv("cross-env", 3)]);
    expect(set.check("tiny-lin")).toBeNull();
    expect(set.check("crossenv")?.name).toBe("cross-env");
  });
});

describe("legitimate pairs seen on real lockfiles stay quiet", () => {
  // each pair fired before the typo-shape rules; the left name is in a real lockfile, the right one has advisories
  const npm = new NameSet("npm", [
    adv("vyper", 5),
    adv("mpath", 5),
    adv("axios", 9),
    adv("9router", 3),
    adv("uglify-js", 6),
    adv("set-value", 5),
    adv("rgb2hex", 3),
    adv("parsel", 4),
    adv("colors", 5),
    adv("utils-extend", 3),
    adv("object-path", 8),
    adv("app-builder-lib", 3),
    adv("rollup-plugin-server", 3),
    adv("react", 9),
    adv("postcss", 9),
    adv("parse-url", 2),
    adv("connect", 6),
    adv("parse", 6),
  ]);
  const cases = [
    "typer", // first letter: vyper
    "upath", // first letter: mpath
    "gaxios", // added first letter: axios
    "router", // 9router
    "uglify-es", // short word: uglify-js
    "get-value", // first letter of a word and a short word: set-value
    "rgb-hex", // a digit: rgb2hex
    "parse5", // a digit: parsel
    "color", // plural of a short word: colors
    "util-extend", // plural of a short word: utils-extend
    "object-hash", // two edits in a short word: object-path
    "app-builder-bin", // app-builder-lib
    "rollup-plugin-terser", // first letter of a word: rollup-plugin-server
    "@chakra-ui/react", // a new scope for bindings is normal
    "@tailwindcss/postcss",
    "parseurl", // separators only, parse-url is not strong
    "@connectrpc/connect", // a scope with the name plus another word is a normal owner name
    "pause", // allow pair: pause and parse are both popular
  ];
  for (const name of cases) test(`npm ${name}`, () => expect(npm.check(name)).toBeNull());

  test("crates.io", () => {
    const set = new NameSet("crates.io", [adv("late-static", 3), adv("serde_cbor", 3), adv("bitvec", 2), adv("uu_id", 2)]);
    for (const n of ["lazy_static", "serde_core", "bit-vec", "uuid"]) expect(set.check(n)).toBeNull();
  });

  test("the same rules still catch typos in those names", () => {
    expect(npm.check("uglify-sj")?.name).toBe("uglify-js"); // a swap is a typo even in a short word
    expect(npm.check("object-pahts")).toBeNull(); // two edits, short word
    expect(npm.check("rollup-plugin-servr")?.name).toBe("rollup-plugin-server");
    expect(npm.check("@react/react")?.name).toBe("react"); // a scope that wears the name
  });
});

describe("helpers", () => {
  test("osa counts a swap of neighbours as one edit", () => {
    expect(osa("electron", "electorn", 2)).toBe(1);
    expect(osa("lodash", "lodash", 1)).toBe(0);
    expect(osa("abcdef", "badcfe", 2)).toBe(3);
    expect(osa("kitten", "sitting", 5)).toBe(3);
  });

  test("forms, skeletons, namespaces", () => {
    expect(compareForm("PyPI", "Foo_Bar")).toBe("foo-bar");
    expect(compareForm("crates.io", "serde_json")).toBe("serde-json");
    expect(skeleton("npm", "@types/node")).toBe(skeleton("npm", "types-node"));
    expect(skeleton("npm", "rnodule")).toBe(skeleton("npm", "module"));
    expect(splitName("Maven", "org.apache:log4j")).toEqual({ ns: "org.apache", base: "log4j" });
    expect(splitName("Go", "github.com/sirupsen/logrus/v2")).toEqual({ ns: "github.com/sirupsen", base: "logrus" });
  });

  test("Go: the same path in another case", () => {
    const set = new NameSet("Go", [adv("github.com/sirupsen/logrus", 3)]);
    expect(set.check("github.com/Sirupsen/logrus")).toMatchObject({ name: "github.com/sirupsen/logrus", rule: "case" });
    expect(set.check("github.com/sirupsen/logrus")).toBeNull();
    expect(set.check("github.com/siruspen/logrus")?.name).toBe("github.com/sirupsen/logrus");
  });
});

describe("names from the user's projects", () => {
  const set = new NameSet("npm", [adv("lodash", 3), proj("@acmecorp/billing-core", 1, 1), proj("leftpad-turbo", 1, 1), proj("tiny-transitive", 1, 0)]);

  test("direct dependencies are well known; a transitive name in one project is only known", () => {
    expect(set.check("leftpad-trbo")?.name).toBe("leftpad-turbo");
    expect(set.check("tiny-transitiv")).toBeNull();
    expect(set.check("tiny-transitive")).toBeNull();
  });

  test("a name in a namespace no public data names is withheld from agents", () => {
    const hit = set.check("billing-core");
    expect(hit).toBeNull(); // base too short for the unscoped-base rule (8+ chars with a dash: billing-core qualifies only when strong)
    const hit2 = set.check("@acmecorp/billing-cor");
    expect(hit2).toBeNull(); // same scope: the owner published both
    const hit3 = set.check("@acmecorq/billing-core");
    expect(hit3).toMatchObject({ name: "@acmecorp/billing-core", privateName: true, sources: ["projects"] });
    const p: PackageCheck = { query: { ecosystem: "npm", name: "@acmecorq/billing-core", version: null }, verdict: "clean", severity: "unknown", hits: [], safeVersion: null, feedAgeMinutes: 5, notes: ["name.lookalike:@acmecorp/billing-core"], lookalike: hit3 };
    expect(lookalikeView(p)).toEqual({ name: null, rule: "edit", distance: 1, withheld: true });
    const view = packageView(p, 400);
    expect(JSON.stringify(view)).not.toContain("@acmecorp/");
    expect(noteCodes(p.notes)).toEqual([{ code: "name.lookalike", meaning: expect.stringContaining("typosquatting") }]);
  });

  test("an unscoped project name is shown", () => {
    const hit = set.check("leftpad-trbo")!;
    expect(hit.privateName).toBe(false);
  });
});

describe("speed", () => {
  test("under 5 ms per name with 50 000 well-known names", () => {
    const rnd = (() => {
      let a = 12345; // mulberry32
      return () => {
        a = (a + 0x6d2b79f5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
      };
    })();
    const al = "abcdefghijklmnopqrstuvwxyz";
    const word = (n: number) => Array.from({ length: n }, () => al[Math.floor(rnd() * 26)]).join("");
    const names: NameEntry[] = [];
    for (let i = 0; i < 50_000; i++) {
      const r = rnd();
      const n = r < 0.4 ? `${word(4 + Math.floor(rnd() * 6))}` : r < 0.8 ? `${word(3 + Math.floor(rnd() * 5))}-${word(3 + Math.floor(rnd() * 6))}` : `@${word(4)}/${word(4 + Math.floor(rnd() * 8))}`;
      names.push(adv(n, 2 + Math.floor(rnd() * 10)));
    }
    const t0 = performance.now();
    const set = new NameSet("npm", names);
    const buildMs = performance.now() - t0;
    expect(set.size).toBeGreaterThan(45_000);
    const queries = names.slice(0, 500).map((e, i) => (i % 2 ? e.name.slice(0, -1) + "x" : e.name.replace(/-/, "")));
    const t1 = performance.now();
    for (const q of queries) set.check(q);
    for (const q of ["some-very-long-package-name-for-tests", "@scope/another-long-name-here", "a", "abcdefghij"]) set.check(q);
    const perName = (performance.now() - t1) / (queries.length + 4);
    console.log(`lookalike: build ${buildMs.toFixed(0)} ms for ${set.size} names, ${perName.toFixed(3)} ms per name`);
    expect(perName).toBeLessThan(5);
  });
});

describe("index on the database", () => {
  test("counts non-malicious advisories, reads projects and answers through check_packages", () => {
    const h = harness();
    try {
      addAdvisory(h.db, { id: "GHSA-aaaa-0001", name: "cross-env" });
      addAdvisory(h.db, { id: "GHSA-aaaa-0002", name: "cross-env" });
      addAdvisory(h.db, { id: "GHSA-aaaa-0007", name: "cross-env" });
      addAdvisory(h.db, { id: "MAL-2026-1", name: "crossenv", malicious: true, ranges: range("0") });
      addAdvisory(h.db, { id: "GHSA-aaaa-0003", name: "oneoff-helper" });
      addAdvisory(h.db, { id: "GHSA-aaaa-0004", name: "gone-pkg", withdrawn: 1 });
      addAdvisory(h.db, { id: "GHSA-aaaa-0005", name: "gone-pkg", withdrawn: 1 });
      const idx = new LookalikeIndex(h.db, { chunkRows: 2 });
      idx.buildNow();
      expect(idx.ready).toBe(true);
      expect(idx.check("npm", "cross_env")?.name).toBe("cross-env");
      expect(idx.check("npm", "crossenv")?.name).toBe("cross-env");
      expect(idx.check("npm", "oneoff-helpr")).toBeNull(); // one advisory: known, not well known
      expect(idx.check("npm", "oneoff-helper")).toBeNull();
      expect(idx.check("npm", "gone-pkh")).toBeNull(); // withdrawn advisories do not count
      expect(idx.check("Alpine", "cross_env")).toBeNull(); // OS packages are not compared
      expect(idx.stats()).toMatchObject({ ready: true, targets: 1 });

      // through the engine: a note, never a finding or a verdict change
      const internal = (h.engine as unknown as { _internal: { lookalike: LookalikeIndex } })._internal;
      internal.lookalike.markAll();
      internal.lookalike.buildNow();
      const [r] = h.engine.checkPackages([{ ecosystem: "npm", name: "cross_env", version: "7.0.3" }]);
      expect(r!.verdict).toBe("clean");
      expect(r!.notes).toContain("name.lookalike:cross-env");
      expect(r!.lookalike).toMatchObject({ name: "cross-env", rule: "separator", sources: ["advisories"] });
      const [m] = h.engine.checkPackages([{ ecosystem: "npm", name: "crossenv", version: "1.0.0" }]);
      expect(m!.verdict).toBe("malicious");
      expect(m!.lookalike?.name).toBe("cross-env");
      expect(h.engine.packageHistory("npm", "cross_env").lookalike?.name).toBe("cross-env");
      const [ok] = h.engine.checkPackages([{ ecosystem: "npm", name: "cross-env", version: "7.0.3" }]);
      expect(ok!.lookalike).toBeNull();
      expect(ok!.notes.some((n) => n.startsWith("name.lookalike"))).toBe(false);

      // a feed run marks its ecosystem for a new reading
      addAdvisory(h.db, { id: "GHSA-aaaa-0006", name: "oneoff-helper" });
      internal.lookalike.markFeed("osv:npm");
      internal.lookalike.buildNow();
      expect(internal.lookalike.check("npm", "oneoff-helpr")?.name).toBe("oneoff-helper");
    } finally {
      h.cleanup();
    }
  });
});
