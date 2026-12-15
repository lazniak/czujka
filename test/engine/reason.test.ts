// U-29: an agent's risk-acceptance reason must be a sentence, not padding: alternating characters, a repeated
// pattern or zero-width characters are refused with risk.reason_too_short.

import { describe, expect, test } from "bun:test";
import { checkAgentReason } from "../../src/engine/risk.ts";
import { CzujkaError } from "../../src/core/types.ts";

function code(r: string): string {
  try {
    checkAgentReason(r);
    return "ok";
  } catch (e) {
    return e instanceof CzujkaError ? e.code : String(e);
  }
}

describe("U-29: reason padding", () => {
  test("the strings from the report and similar padding are refused", () => {
    const bad = [
      "a b a b a b a b a b a",
      "ab ab ab ab ab ab ab ab ab",
      "abc def abc def abc def abc def",
      "abc def ghi abc def ghi abc def ghi",
      "abcabcabcabcabcabcabcabc",
      "x y z x y z x y z x y z x y",
      "1 2 3 4 5 6 7 8 9 0 1 2 3",
      `ok${"​".repeat(30)}`,
      `the user accepted​​​​ this`,
      `user agreed in chat today‮`,
      `accepted by user${"️".repeat(10)}`,
      "aaaa bbbb aaaa bbbb aaaa",
      "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
    ];
    for (const r of bad) expect({ r, c: code(r) }).toEqual({ r, c: "risk.reason_too_short" });
  });

  test("real reasons in English and Polish pass", () => {
    const good = [
      "not reachable: only used in the build script",
      "because the user said so in chat",
      "dev only tool, never shipped to users",
      "the vulnerable function is never called here",
      "Użytkownik zaakceptował ryzyko do aktualizacji w styczniu",
      "template() is not reachable from user input",
      "WAF blocks the path; upgrade planned in Q1",
      "only a test fixture,\nnot deployed anywhere",
    ];
    for (const r of good) expect({ r, c: code(r) }).toEqual({ r, c: "ok" });
  });
});
