import { describe, expect, test } from "bun:test";
import { resolve } from "node:path";
import { lintI18n, hardcoded, dynamicPrefixes, literalKeys } from "../../scripts/i18n-lint.ts";

const load = (p: string): Promise<any> => import(p);
const LIB = resolve(import.meta.dir, "../../src/ui/public/js/lib");

describe("i18n dictionaries", () => {
  test("linter finds no errors (keys, placeholders, plurals, usage, hardcoded text, dashes)", async () => {
    const r = await lintI18n();
    const errors = r.issues.filter((i) => i.level === "error");
    if (errors.length) console.log(errors.map((e) => `${e.code} ${e.message}`).join("\n"));
    expect(errors).toEqual([]);
    expect(r.languages).toEqual(["pl", "en"]);
    expect(r.keys).toBeGreaterThan(500);
  });

  test("linter helpers catch what they should", () => {
    expect(hardcoded('h("p", { text: "Hello there" })')).toEqual(["Hello there"]);
    expect(hardcoded('h("p", { text: t("a.b") })')).toEqual([]);
    expect(hardcoded('h("p", { class: "plain text" })')).toEqual([]);
    expect(dynamicPrefixes('t("sev." + x); t(`prio.${p}.long`)')).toEqual(["sev.", "prio."]);
    expect(literalKeys('t("a.b", {}); has("c.d"); t(x)')).toEqual(["a.b", "c.d"]);
  });

  test("translate(): plural categories, numbers, fallback", async () => {
    const { translate, pickLanguage } = await load(resolve(LIB, "i18n.js"));
    const pl = (await load(resolve(import.meta.dir, "../../src/ui/public/i18n/pl.js"))).default;
    const en = (await load(resolve(import.meta.dir, "../../src/ui/public/i18n/en.js"))).default;
    const d = { pl, en };
    expect(translate(d, "pl", "project.components", { n: 1 })).toBe("1 składnik");
    expect(translate(d, "pl", "project.components", { n: 3 })).toBe("3 składniki");
    expect(translate(d, "pl", "project.components", { n: 5 })).toBe("5 składników");
    expect(translate(d, "en", "project.components", { n: 1 })).toBe("1 component");
    expect(translate(d, "en", "project.components", { n: 12000 })).toBe("12,000 components");
    expect(translate(d, "pl", "project.components", { n: 12000 })).toBe("12 000 składników");
    expect(translate(d, "pl", "no.such.key")).toBe("no.such.key");
    expect(translate({ pl: {}, en }, "pl", "action.save")).toBe("Save");
    expect(pickLanguage({ navigatorLangs: ["de-DE", "pl-PL"] })).toBe("pl");
    expect(pickLanguage({ navigatorLangs: ["de-DE"] })).toBe("en");
    expect(pickLanguage({ stored: "en", navigatorLangs: ["pl"] })).toBe("en");
    expect(pickLanguage({ setting: "pl", stored: "en" })).toBe("pl");
    expect(pickLanguage({ setting: "auto", stored: "xx", navigatorLangs: ["pl"] })).toBe("pl");
  });
});
