import { describe, expect, test } from "bun:test";
import { dynamicPrefixes, hardcoded, literalKeys, scanSource, stringLiterals, stripComments } from "../../scripts/i18n-lint.ts";
import { bareCode } from "../../scripts/js-scan.ts";

describe("i18n-lint tokenizer: stringLiterals", () => {
  test("plain strings with escapes, other quote kinds inside, and empty strings", () => {
    expect(stringLiterals(`a("x", 'y', "it's", 'say "hi"', "q\\"uote", 'q\\'uote', "", '')`)).toEqual(["x", "y", "it's", 'say "hi"', 'q\\"uote', "q\\'uote", "", ""]);
  });

  test("an apostrophe or a backtick in a comment does not change the parity of what follows", () => {
    const src = [
      "// don't use a `template here",
      'const a = "one";',
      "/* it's a `block",
      "   comment with \"quotes\" and `ticks` */",
      "const b = 'two';",
      "const c = `three`; // trailing ` backtick",
      'const d = "four";',
    ].join("\n");
    expect(stringLiterals(src)).toEqual(["one", "two", "three", "four"]);
  });

  test("template literal with ${} expressions: chunks and nested strings are all seen, in order", () => {
    expect(stringLiterals("const s = `a.${x}.b`;")).toEqual(["a.", ".b"]);
    expect(stringLiterals('const s = `head ${cond ? "yes" : \'no\'} tail`;')).toEqual(["head ", "yes", "no", " tail"]);
    // nested template inside an expression, braces in a nested object and in a string
    expect(stringLiterals("x = `a${ f({ k: `n${ y }m` }) }b${ \"}\" }c`; z = 'after';")).toEqual(["a", "n", "m", "b", "}", "c", "after"]);
    // a template that ends in an expression, and a backtick inside a string inside the expression
    expect(stringLiterals('x = `${ "`" }`; y = "next";')).toEqual(["", "`", "", "next"]);
    // $ without a brace stays text, an escaped ${ is text, an escaped backtick does not end the template
    expect(stringLiterals("x = `cost $5 \\${no} \\` still`; y = 'z';")).toEqual(["cost $5 \\${no} \\` still", "z"]);
  });

  test("comment markers inside strings and templates are not comments", () => {
    expect(stringLiterals('a = "http://example.org/x"; b = \'/* not a comment */\'; c = "end";')).toEqual(["http://example.org/x", "/* not a comment */", "end"]);
    expect(stringLiterals("a = `//${ x }/*`; b = 'k';")).toEqual(["//", "/*", "k"]);
  });

  test("regex literals: quotes, backticks and slashes inside a class do not open strings", () => {
    expect(stringLiterals(`const re = /["'\`]/g; const s = "after";`)).toEqual(["after"]);
    expect(stringLiterals(`const re = /[/"]+\\/x/i.test(v) ? 'a' : "b";`)).toEqual(["a", "b"]);
    expect(stringLiterals(`if (x) return /'/.test(y); z = "ok";`)).toEqual(["ok"]);
    expect(stringLiterals(`split(/\\s*,\\s*/).map((p) => "p");`)).toEqual(["p"]);
    expect(stringLiterals(`x = a ? /\`/ : /'/; y = "tail";`)).toEqual(["tail"]);
  });

  test("division is not a regex", () => {
    expect(stringLiterals(`const r = (a + b) / 2; const s = "x" / 'y'; const t2 = 'k'; // don't`)).toEqual(["x", "y", "k"]);
    expect(stringLiterals(`n = a[1] / b / c; m = i++ / 2; s = "ok";`)).toEqual(["ok"]);
    expect(stringLiterals(`v = total / count; w = "it's";`)).toEqual(["it's"]);
  });

  test("an unterminated quote ends at the line, an unterminated template or comment at the end of the file", () => {
    expect(stringLiterals(`a = "broken\nb = 'fine';`)).toEqual(["broken", "fine"]);
    expect(stringLiterals("a = `never closed ${ x }\nmore")).toEqual(["never closed ", "\nmore"]);
    expect(stringLiterals('a = "x"; /* never closed "y"')).toEqual(["x"]);
  });

  test("line continuation inside a string and CRLF line ends", () => {
    expect(stringLiterals('a = "one \\\n two"; b = "x";')).toEqual(["one \\\n two", "x"]);
    expect(stringLiterals('a = "x"; // it\'s\r\nb = "y";\r\n')).toEqual(["x", "y"]);
  });

  test("unicode identifiers and keywords before a slash", () => {
    expect(stringLiterals(`const żółć = 4 / 2; const s = "ok";`)).toEqual(["ok"]);
    expect(stringLiterals(`return /"/.test(x) && typeof /'/ === "object";`)).toEqual(["object"]);
  });
});

describe("i18n-lint tokenizer: stripComments and the checks built on it", () => {
  test("comments become spaces, offsets and newlines are preserved, strings stay", () => {
    const src = 'a = "x"; // c1 `\nb = /* c2 \n c3 */ "y";\n';
    const out = stripComments(src);
    expect(out.length).toBe(src.length);
    expect(out.split("\n").length).toBe(src.split("\n").length);
    expect(out).not.toContain("c1");
    expect(out).not.toContain("c3");
    expect(out).toContain('"x"');
    expect(out).toContain('"y"');
    expect(scanSource(src).code).toBe(out);
  });

  test("hardcoded text, literal keys and dynamic prefixes ignore commented-out code", () => {
    const src = [
      '// h("p", { text: "Commented out text" });',
      '/* t("old.key"); t("sev." + x); */',
      'h("p", { text: "Real text" });',
      't("real.key");',
      "t(`prio.${p}.long`);",
    ].join("\n");
    expect(hardcoded(src)).toEqual(["Real text"]);
    expect(literalKeys(src)).toEqual(["real.key"]);
    expect(dynamicPrefixes(src)).toEqual(["prio."]);
  });

  test("a text-like prop after a template literal with ${} is still found", () => {
    const src = ["const label = `${n} items (it's fine)`;", 'h("p", { text: "Still caught" });'].join("\n");
    expect(hardcoded(src)).toEqual(["Still caught"]);
  });
});

describe("js-scan: bare view (strings blanked, expressions kept)", () => {
  test("string and template text disappears, code in ${} stays, offsets are preserved", () => {
    const src = 'const a = fetch("fetch(x)"); // fetch(y)\nconst b = `fetch ${fetch(z)} fetch`;';
    const bare = bareCode(src);
    expect(bare.length).toBe(src.length);
    expect(bare.match(/fetch/g)).toHaveLength(2); // the real call and the one inside ${}
    expect(bare).toContain("fetch(z)");
    expect(bare).not.toContain("fetch(x)");
    expect(bare).not.toContain("fetch(y)");
    expect(bareCode("x = 'a\\'b'; y = 1;")).toBe("x = '    '; y = 1;");
    expect(bareCode("ok = /fetch\\(/g.test(s) && fetch(u);").match(/fetch/g)).toHaveLength(1); // a regex body is not code
  });
});
