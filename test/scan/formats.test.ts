import { describe, expect, test } from "bun:test";
import { FormatError, parseJsonc, stripJsonc } from "../../src/scan/formats/jsonc.ts";
import { parseToml } from "../../src/scan/formats/toml.ts";
import { descendants, parseXml } from "../../src/scan/formats/xml.ts";
import { parseYaml, parseYamlAll } from "../../src/scan/formats/yaml.ts";

describe("jsonc", () => {
  test("comments and trailing commas", () => {
    const v = parseJsonc(`{
      // line comment
      "a": [1, 2, /* inline */ 3,],
      "b": { "url": "http://x//y", "s": "/* not a comment */", },
    }`);
    expect(v).toEqual({ a: [1, 2, 3], b: { url: "http://x//y", s: "/* not a comment */" } });
  });
  test("comma inside string is kept", () => {
    expect(stripJsonc('{"a":", }"}')).toBe('{"a":", }"}');
  });
  test("invalid input throws FormatError", () => {
    expect(() => parseJsonc("{")).toThrow(FormatError);
  });
  test("__proto__ key does not pollute", () => {
    const v = parseJsonc('{"__proto__": {"polluted": 1}}') as Record<string, unknown>;
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(Object.keys(v)).toEqual(["__proto__"]);
  });
});

describe("yaml", () => {
  test("mappings, sequences, scalars stay strings", () => {
    const v = parseYaml(`
name: test   # comment
version: 1.10
flag: true
empty:
list:
  - a
  - "b # not comment"
  - 'it''s'
nested:
  deep:
    key: value
seq_same_indent:
- x
- y
`);
    expect(v).toEqual({
      name: "test",
      version: "1.10",
      flag: true,
      empty: null,
      list: ["a", "b # not comment", "it's"],
      nested: { deep: { key: "value" } },
      seq_same_indent: ["x", "y"],
    });
  });
  test("sequence of mappings", () => {
    const v = parseYaml(`steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
  - name: run
    run: echo hi
`);
    expect(v).toEqual({ steps: [{ uses: "actions/checkout@v4", with: { "fetch-depth": "0" } }, { name: "run", run: "echo hi" }] });
  });
  test("flow collections and quoted keys", () => {
    const v = parseYaml(`'@babel/core@7.24.0':
  resolution: {integrity: sha512-abc}
  engines: {node: '>=6.9.0'}
  list: [a, "b, c", [d]]
/lodash@4.17.21:
  dev: false
`);
    expect(v).toEqual({
      "@babel/core@7.24.0": { resolution: { integrity: "sha512-abc" }, engines: { node: ">=6.9.0" }, list: ["a", "b, c", ["d"]] },
      "/lodash@4.17.21": { dev: false },
    });
  });
  test("block scalars", () => {
    const v = parseYaml(`run: |
  echo one
  echo two
folded: >-
  a
  b
keep: |+
  x

after: 1
`) as Record<string, unknown>;
    expect(v.run).toBe("echo one\necho two\n");
    expect(v.folded).toBe("a b");
    expect(v.keep).toBe("x\n\n");
    expect(v.after).toBe("1");
  });
  test("anchors, aliases and merge keys", () => {
    const v = parseYaml(`base: &b
  image: node:18
  ports: [80]
svc:
  <<: *b
  ports: [81]
ref: *b
`) as Record<string, Record<string, unknown>>;
    expect(v.svc).toEqual({ ports: ["81"], image: "node:18" });
    expect(v.ref).toBe(v.base!);
  });
  test("multiple documents", () => {
    expect(parseYamlAll("a: 1\n---\nb: 2\n---\n")).toEqual([{ a: "1" }, { b: "2" }, null]);
  });
  test("too deep and malformed input throw FormatError", () => {
    expect(() => parseYaml("[".repeat(200) + "]".repeat(200))).toThrow(FormatError);
    expect(() => parseYaml("a: 1\n   b: 2\n  c: 3\n")).toThrow(FormatError);
  });
  test("__proto__ key is an own property", () => {
    const v = parseYaml("__proto__:\n  polluted: 1\n") as Record<string, unknown>;
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(Object.prototype.hasOwnProperty.call(v, "__proto__")).toBe(true);
  });
  test("crlf line endings", () => {
    expect(parseYaml("a: 1\r\nb:\r\n  - x\r\n")).toEqual({ a: "1", b: ["x"] });
  });
});

describe("toml", () => {
  test("tables, arrays of tables, inline tables, strings", () => {
    const t = parseToml(`
# comment
title = "x" # trailing
[package]
name = "demo"
version = "0.1.0"
authors = ["a", 'b',]

[dependencies]
serde = { version = "1.0", features = ["derive"] }
"quoted.key" = '1'
a.b.c = 1

[[package.metadata]]
n = 1
[[package.metadata]]
n = 2

[multi]
s = """
line1
line2"""
lit = '''raw\\n'''
num = 1_000
f = 3.5
date = 1979-05-27T07:32:00Z
arr = [
  1, # one
  2,
]
`);
    expect(t.title).toBe("x");
    expect(t.package).toMatchObject({ name: "demo", version: "0.1.0", authors: ["a", "b"], metadata: [{ n: 1 }, { n: 2 }] });
    expect(t.dependencies).toEqual({ serde: { version: "1.0", features: ["derive"] }, "quoted.key": "1", a: { b: { c: 1 } } });
    expect(t.multi).toEqual({ s: "line1\nline2", lit: "raw\\n", num: 1000, f: 3.5, date: "1979-05-27T07:32:00Z", arr: [1, 2] });
  });
  test("errors carry line numbers", () => {
    try {
      parseToml('a = "x"\nb = \n');
      throw new Error("no throw");
    } catch (e) {
      expect(e).toBeInstanceOf(FormatError);
      expect((e as FormatError).line).toBe(2);
    }
  });
});

describe("xml", () => {
  test("elements, attributes, entities, CDATA, namespaces", () => {
    const x = parseXml(`<?xml version="1.0"?>
<!-- c -->
<project xmlns="http://maven.apache.org/POM/4.0.0" xmlns:x="urn:x">
  <x:name a="1 &amp; 2">A &lt; B</x:name>
  <d><![CDATA[<raw>]]></d>
  <empty/>
</project>`);
    expect(x.name).toBe("project");
    expect(x.children.map((c) => c.name)).toEqual(["name", "d", "empty"]);
    expect(x.children[0]!.attrs.a).toBe("1 & 2");
    expect(x.children[0]!.text).toBe("A < B");
    expect(x.children[1]!.text).toBe("<raw>");
    expect(x.children[0]!.line).toBe(4);
  });
  test("DOCTYPE entities are never expanded (XXE)", () => {
    const x = parseXml(`<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>`);
    expect(x.text).toBe("&xxe;");
  });
  test("mismatched tags throw", () => {
    expect(() => parseXml("<a><b></a>")).toThrow(FormatError);
    expect(() => parseXml("<a>")).toThrow(FormatError);
  });
  test("descendants", () => {
    const x = parseXml("<a><b><c/></b><c/></a>");
    expect(descendants(x, "c").length).toBe(2);
  });
});
