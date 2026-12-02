// Glob and .gitignore matching without regular expressions (security review S-07, S-01).
// Expected results come from git itself:
//  - wildmatch cases: git's test suite t/t3070-wildmatch.sh (https://github.com/git/git/blob/master/t/t3070-wildmatch.sh),
//    the column for wildmatch with WM_PATHNAME, which is what .gitignore uses;
//  - .gitignore cases: the "PATTERN FORMAT" and "EXAMPLES" sections of https://git-scm.com/docs/gitignore.
import { describe, expect, test } from "bun:test";
import { compileGlob, compilePattern, GLOB_LIMITS, GlobBudgetError, isIgnored, parseGitignore, wildmatch } from "../../src/scan/glob.ts";

describe("wildmatch (git t3070, pathname mode)", () => {
  const cases: [string, string, boolean][] = [
    // basic
    ["foo", "foo", true],
    ["bar", "foo", false],
    ["???", "foo", true],
    ["??", "foo", false],
    ["*", "foo", true],
    ["f*", "foo", true],
    ["*f", "foo", false],
    ["*foo*", "foo", true],
    ["*ob*a*r*", "foobar", true],
    ["*ab", "aaaaaaabababab", true],
    ["foo\\*", "foo*", true],
    ["foo\\*bar", "foobar", false],
    ["f\\\\oo", "f\\oo", true],
    ["*[al]?", "ball", true],
    ["[ten]", "ten", false],
    ["**[!te]", "ten", true],
    ["**[!ten]", "ten", false],
    ["t[a-g]n", "ten", true],
    ["t[!a-g]n", "ten", false],
    ["t[!a-g]n", "ton", true],
    ["t[^a-g]n", "ton", true],
    ["a[]]b", "a]b", true],
    ["a[]-]b", "a-b", true],
    ["a[]-]b", "a]b", true],
    ["a[]-]b", "aab", false],
    ["a[]a-]b", "aab", true],
    ["]", "]", true],
    ["\\??\\?b", "?a?b", true],
    ["\\a\\b\\c", "abc", true],
    ["@foo", "@foo", true],
    ["@foo", "foo", false],
    ["\\[ab]", "[ab]", true],
    ["[[]ab]", "[ab]", true],
    ["[[:]ab]", "[ab]", true],
    ["[[::]ab]", "[ab]", false],
    ["[[:digit]ab]", "[ab]", true],
    ["[\\]]", "]", true],
    ["[\\-_]", "-", true],
    ["a[c-c]st", "acrt", false],
    ["a[c-c]rt", "acrt", true],
    ["[!]-]", "]", false],
    ["[!]-]", "a", true],
    ["\\", "\\", false],
    ["*/\\", "XXX/\\", false],
    ["*/\\\\", "XXX/\\", true],
    // slashes
    ["foo*bar", "foo/baz/bar", false],
    ["foo**bar", "foo/baz/bar", false],
    ["foo/**/bar", "foo/baz/bar", true],
    ["foo/**/**/bar", "foo/baz/bar", true],
    ["foo/**/bar", "foo/b/a/z/bar", true],
    ["foo/**/bar", "foo/bar", true],
    ["foo?bar", "foo/bar", false],
    ["foo[/]bar", "foo/bar", false],
    ["f[^eiu][^eiu][^eiu][^eiu][^eiu]r", "foo/bar", false],
    ["f[^eiu][^eiu][^eiu][^eiu][^eiu]r", "foo-bar", true],
    ["**/foo", "foo", true],
    ["**/foo", "XXX/foo", true],
    ["**/foo", "bar/baz/foo", true],
    ["*/foo", "bar/baz/foo", false],
    ["**/bar*", "foo/bar/baz", false],
    ["**/bar/*", "deep/foo/bar/baz", true],
    ["**/bar/*", "deep/foo/bar", false],
    ["*/bar/**", "foo/bar/baz/x", true],
    ["*/bar/**", "deep/foo/bar/baz/x", false],
    ["**/bar/*/*", "deep/foo/bar/baz/x", true],
    ["**/t[o]", "foo/bar/baz/to", true],
    ["-*-*-*-*-*-*-12-*-*-*-m-*-*-*", "-adobe-courier-bold-o-normal--12-120-75-75-m-70-iso8859-1", true],
    ["-*-*-*-*-*-*-12-*-*-*-m-*-*-*", "-adobe-courier-bold-o-normal--12-120-75-75-X-70-iso8859-1", false],
    ["XXX/*/*/*/*/*/*/12/*/*/*/m/*/*/*", "XXX/adobe/courier/bold/o/normal//12/120/75/75/m/70/iso8859/1", true],
    ["XXX/*/*/*/*/*/*/12/*/*/*/m/*/*/*", "XXX/adobe/courier/bold/o/normal//12/120/75/75/X/70/iso8859/1", false],
    ["**/*a*b*g*n*t", "abcd/abcdefg/abcdefghijk/abcdefghijklmnop.txt", true],
    ["**/*a*b*g*n*t", "abcd/abcdefg/abcdefghijk/abcdefghijklmnop.txtz", false],
    ["*/*/*", "foo", false],
    ["*/*/*", "foo/bar", false],
    ["*/*/*", "foo/bba/arr", true],
    ["*/*/*", "foo/bb/aa/rr", false],
    ["**/**/**", "foo/bb/aa/rr", true],
    ["*X*i", "abcXdefXghi", true],
    ["*X*i", "ab/cXd/efXg/hi", false],
    ["*/*X*/*/*i", "ab/cXd/efXg/hi", true],
    ["**/*X*/**/*i", "ab/cXd/efXg/hi", true],
    // character class names
    ["[[:alpha:]][[:digit:]][[:upper:]]", "a1B", true],
    ["[[:digit:][:upper:][:space:]]", "a", false],
    ["[[:digit:][:upper:][:space:]]", "A", true],
    ["[[:digit:][:upper:][:space:]]", "1", true],
    ["[[:digit:][:upper:][:space:]]", " ", true],
    ["[a-c[:digit:]x-z]", "5", true],
    ["[a-c[:digit:]x-z]", "b", true],
    ["[a-c[:digit:]x-z]", "y", true],
    ["[a-c[:digit:]x-z]", "q", false],
  ];
  for (const [pattern, text, want] of cases) {
    test(`${pattern}  vs  ${text}`, () => {
      expect(wildmatch(pattern, text)).toBe(want);
    });
  }
});

describe(".gitignore semantics (git-scm.com/docs/gitignore)", () => {
  const ig = (text: string, base = "") => [parseGitignore(base, text)];
  test("trailing slash matches folders only, at any depth without a middle slash", () => {
    expect(isIgnored("frotz/x", ig("frotz/\n"))).toBe(true);
    expect(isIgnored("a/frotz/x", ig("frotz/\n"))).toBe(true);
    expect(isIgnored("frotz", ig("frotz/\n"))).toBe(false);
  });
  test("a middle slash anchors to the .gitignore folder; doc/frotz and /doc/frotz are the same", () => {
    expect(isIgnored("doc/frotz/x", ig("doc/frotz/\n"))).toBe(true);
    expect(isIgnored("a/doc/frotz/x", ig("doc/frotz/\n"))).toBe(false);
    expect(isIgnored("doc/frotz", ig("/doc/frotz\n"))).toBe(isIgnored("doc/frotz", ig("doc/frotz\n")));
    expect(isIgnored("bin", ig("/bin\n"))).toBe(true);
    expect(isIgnored("a/bin", ig("/bin\n"))).toBe(false);
  });
  test("*.html and hello.* match names at any level", () => {
    expect(isIgnored("x.html", ig("*.html\n"))).toBe(true);
    expect(isIgnored("a/b/x.html", ig("*.html\n"))).toBe(true);
    expect(isIgnored("hello.c", ig("hello.*\n"))).toBe(true);
    expect(isIgnored("a/hello.txt", ig("hello.*\n"))).toBe(true);
    expect(isIgnored("hello", ig("hello.*\n"))).toBe(false);
  });
  test("foo/* matches foo/test.json and foo/bar; foo/bar/hello.c only through its folder", () => {
    expect(isIgnored("foo/test.json", ig("foo/*\n"))).toBe(true);
    expect(wildmatch("foo/*", "foo/bar/hello.c")).toBe(false);
    expect(isIgnored("foo/bar/hello.c", ig("foo/*\n"))).toBe(true);
  });
  test("leading, trailing and middle **", () => {
    expect(isIgnored("foo", ig("**/foo\n"))).toBe(true);
    expect(isIgnored("x/y/foo", ig("**/foo\n"))).toBe(true);
    expect(isIgnored("foo/bar", ig("**/foo/bar\n"))).toBe(true);
    expect(isIgnored("a/foo/bar", ig("**/foo/bar\n"))).toBe(true);
    expect(isIgnored("foo/x/bar", ig("**/foo/bar\n"))).toBe(false);
    expect(isIgnored("abc/x", ig("abc/**\n"))).toBe(true);
    expect(isIgnored("abc/x/y", ig("abc/**\n"))).toBe(true);
    expect(isIgnored("abc", ig("abc/**\n"))).toBe(false);
    for (const p of ["a/b", "a/x/b", "a/x/y/b"]) expect(isIgnored(p, ig("a/**/b\n"))).toBe(true);
    expect(isIgnored("a/x/c", ig("a/**/b\n"))).toBe(false);
  });
  test("example: exclude everything except foo/bar", () => {
    const rules = ig("/*\n!/foo\n/foo/*\n!/foo/bar\n");
    expect(isIgnored("x", rules)).toBe(true);
    expect(isIgnored("foo/baz", rules)).toBe(true);
    expect(isIgnored("foo/bar", rules)).toBe(false);
    expect(isIgnored("foo/bar/q", rules)).toBe(false);
  });
  test("negation, and no re-including below an excluded folder", () => {
    const rules = ig("*.log\n!important.log\nbuild/\n!build/keep.txt\n");
    expect(isIgnored("x.log", rules)).toBe(true);
    expect(isIgnored("important.log", rules)).toBe(false);
    expect(isIgnored("build/keep.txt", rules)).toBe(true);
  });
  test("escapes, comments and trailing spaces", () => {
    expect(isIgnored("#foo", ig("\\#foo\n"))).toBe(true);
    expect(isIgnored("#foo", ig("#foo\n"))).toBe(false);
    expect(isIgnored("!important", ig("\\!important\n"))).toBe(true);
    expect(isIgnored("bar", ig("bar   \n"))).toBe(true);
    expect(isIgnored("foo ", ig("foo\\ \n"))).toBe(true);
    expect(isIgnored("foo", ig("foo\\ \n"))).toBe(false);
  });
  test("character classes and ? never match a slash", () => {
    expect(isIgnored("file5.txt", ig("file[0-9].txt\n"))).toBe(true);
    expect(isIgnored("filea.txt", ig("file[0-9].txt\n"))).toBe(false);
    expect(isIgnored("a/b", ig("a?b\n"))).toBe(false);
    expect(isIgnored("a-b", ig("a?b\n"))).toBe(true);
  });
  test("nested .gitignore files: outer first, last match wins", () => {
    const files = [parseGitignore("", "*.tmp\n"), parseGitignore("sub", "!keep.tmp\n")];
    expect(isIgnored("keep.tmp", files)).toBe(true);
    expect(isIgnored("sub/keep.tmp", files)).toBe(false);
    expect(isIgnored("sub/other.tmp", files)).toBe(true);
  });
  test("CRLF line endings", () => {
    expect(isIgnored(".env", ig(".env\r\n!x\r\n"))).toBe(true);
  });
});

describe("patterns that cannot be built are skipped with a problem, never thrown", () => {
  test("reversed range, unterminated class, bad class name, trailing backslash, too long, too many", () => {
    const text = ["[z-a]", "ok.txt", "[abc", "[[:nope:]]", "abc\\", "x".repeat(GLOB_LIMITS.patternChars + 1)].join("\n");
    const f = parseGitignore("", text);
    expect(f.problems).toEqual([
      { line: 1, reason: "range_order" },
      { line: 3, reason: "unterminated_class" },
      { line: 4, reason: "class_name" },
      { line: 5, reason: "trailing_backslash" },
      { line: 6, reason: "too_long" },
    ]);
    expect(f.rules.map((r) => r.line)).toEqual([2]);
    expect(isIgnored("ok.txt", [f])).toBe(true);
    const many = parseGitignore("", Array.from({ length: GLOB_LIMITS.patternsPerFile + 10 }, (_, i) => `f${i}`).join("\n"));
    expect(many.rules.length).toBe(GLOB_LIMITS.patternsPerFile);
    expect(many.problems).toEqual([{ line: GLOB_LIMITS.patternsPerFile + 1, reason: "too_many" }]);
    expect(compilePattern("[z-a]")).toBe("range_order");
    expect(compileGlob("[z-a]")).toBeNull();
    expect(() => parseGitignore("", "\0[\\")).not.toThrow();
  });
  test("paths longer than the limit never match", () => {
    expect(wildmatch("*", "a".repeat(GLOB_LIMITS.pathChars + 1))).toBe(false);
    expect(isIgnored("a".repeat(GLOB_LIMITS.pathChars + 1), [parseGitignore("", "*\n")])).toBe(false);
  });
});

describe("exclude globs (project guidelines)", () => {
  test("anchoring, folder coverage and folder-only patterns", () => {
    const g = (p: string) => compileGlob(p)!;
    expect(g("examples").test("examples/")).toBe(true);
    expect(g("examples").test("a/examples/x.txt")).toBe(true);
    expect(g("/examples").test("a/examples/")).toBe(false);
    expect(g("tests/**").test("tests/a/b.txt")).toBe(true);
    expect(g("**/*.min.js").test("a/b/c.min.js")).toBe(true);
    expect(g("logs/").test("logs/")).toBe(true);
    expect(g("logs/").test("logs/x.txt")).toBe(true);
    expect(g("logs/").test("logs")).toBe(false);
    expect(g("tests\\fixtures").test("tests/fixtures/x")).toBe(true);
  });
});

describe("no catastrophic backtracking (S-07)", () => {
  const time = (fn: () => unknown) => {
    const t = performance.now();
    fn();
    return performance.now() - t;
  };
  test("*a*a*a*a*a*a*a*a*a*a*a*ab against 255 letters a: under 50 ms", () => {
    const pattern = "*a*a*a*a*a*a*a*a*a*a*a*ab";
    const name = "a".repeat(255);
    wildmatch(pattern, name);
    const ms = time(() => expect(wildmatch(pattern, name)).toBe(false));
    expect(ms).toBeLessThan(50);
    const ig = [parseGitignore("", pattern + "\n")];
    const ms2 = time(() => expect(isIgnored(`${name}/.env`, ig)).toBe(false));
    expect(ms2).toBeLessThan(50);
  });
  test("**a**a**a**a**a**a**a**a**a**a**b against 4000 characters: under 50 ms", () => {
    const g = compileGlob("**a**a**a**a**a**a**a**a**a**a**b")!;
    const path = "a".repeat(4000);
    g.test(path);
    const ms = time(() => expect(g.test(path)).toBe(false));
    expect(ms).toBeLessThan(50);
    const withSlashes = Array.from({ length: 1000 }, () => "aaa").join("/");
    const ms2 = time(() => g.test(withSlashes));
    expect(ms2).toBeLessThan(50);
  });
  test("a step budget stops a match and says so", () => {
    expect(() => wildmatch("*a*a*a*a*b", "a".repeat(4000), { left: 100 })).toThrow(GlobBudgetError);
  });
});
