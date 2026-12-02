import { describe, expect, test } from "bun:test";
import { computePriority, dueAt, type PriorityInput } from "../../src/engine/priority.ts";
import { DAY } from "./helpers.ts";

const base: PriorityInput = {
  kind: "vulnerability",
  severity: "low",
  kev: false,
  epss: null,
  exposure: "internal",
  criticality: "normal",
  dev: false,
  relaxDev: true,
  confidence: "confirmed",
  eolStatus: null,
};
const P = (o: Partial<PriorityInput>) => computePriority({ ...base, ...o });

describe("base table (ARCHITEKTURA §5.4, first matching row)", () => {
  const rows: Array<[string, Partial<PriorityInput>, string, string[]]> = [
    // P1
    ["malicious package", { kind: "malicious", severity: "unknown" }, "P1", ["malicious"]],
    ["KEV", { severity: "low", kev: true }, "P1", ["kev"]],
    ["EPSS >= 0.5", { severity: "medium", epss: 0.5 }, "P1", ["epss>=0.5"]],
    ["critical + internet", { severity: "critical", exposure: "internet" }, "P1", ["severity:critical", "exposure:internet"]],
    // P2
    ["critical", { severity: "critical" }, "P2", ["severity:critical"]],
    ["high + EPSS >= 0.1", { severity: "high", epss: 0.1 }, "P2", ["severity:high", "epss>=0.1"]],
    ["high + internet", { severity: "high", exposure: "internet" }, "P2", ["severity:high", "exposure:internet"]],
    ["EOL runtime + internet", { kind: "eol", severity: "high", eolStatus: "eol", exposure: "internet" }, "P2", ["eol", "exposure:internet"]],
    // P3
    ["high", { severity: "high" }, "P3", ["severity:high"]],
    ["high, EPSS just below 0.1", { severity: "high", epss: 0.0999 }, "P3", ["severity:high"]],
    ["medium", { severity: "medium" }, "P3", ["severity:medium"]],
    ["medium + internet stays P3", { severity: "medium", exposure: "internet" }, "P3", ["severity:medium"]],
    ["EOL runtime", { kind: "eol", severity: "high", eolStatus: "eol" }, "P3", ["eol"]],
    ["config rule high", { kind: "config", severity: "high" }, "P3", ["config:high"]],
    ["config rule critical", { kind: "config", severity: "critical" }, "P2", ["config:critical"]],
    // P4
    ["low", { severity: "low" }, "P4", ["severity:low"]],
    ["unknown", { severity: "unknown" }, "P4", ["severity:unknown"]],
    ["EPSS 0.49 low", { severity: "low", epss: 0.49 }, "P4", ["severity:low"]],
    ["config rule medium", { kind: "config", severity: "medium" }, "P4", ["config:medium"]],
    ["config rule low", { kind: "config", severity: "low" }, "P4", ["config:low"]],
    ["EOL soon", { kind: "eol", severity: "low", eolStatus: "eol_soon" }, "P4", ["eol_soon"]],
  ];
  for (const [label, input, want, reasons] of rows) {
    test(label, () => {
      const r = P(input);
      expect(r.priority).toBe(want as never);
      expect(r.base).toBe(want as never);
      expect(r.reasons).toEqual(reasons);
    });
  }
});

describe("corrections", () => {
  test("dev-only dependency: one class lower", () => {
    expect(P({ severity: "critical", dev: true })).toMatchObject({ base: "P2", priority: "P3" });
    expect(P({ severity: "critical", dev: true }).reasons).toContain("dev-relaxed");
    expect(P({ kev: true, dev: true }).priority).toBe("P2");
    expect(P({ severity: "low", dev: true }).priority).toBe("P4"); // floor
    expect(P({ severity: "low", dev: true }).reasons).not.toContain("dev-relaxed");
  });
  test("dev-only: switched off by relaxDevDependencies:false", () => {
    expect(P({ severity: "critical", dev: true, relaxDev: false }).priority).toBe("P2");
  });
  test("dev-only: never for malicious packages", () => {
    const r = P({ kind: "malicious", dev: true });
    expect(r.priority).toBe("P1");
    expect(r.reasons).not.toContain("dev-relaxed");
  });
  test("high criticality: one class higher, not above P1", () => {
    expect(P({ severity: "high", criticality: "high" })).toMatchObject({ base: "P3", priority: "P2" });
    expect(P({ severity: "low", criticality: "high" }).priority).toBe("P3");
    expect(P({ kev: true, criticality: "high" }).priority).toBe("P1");
    expect(P({ kev: true, criticality: "high" }).reasons).not.toContain("criticality:high");
  });
  test("local exposure: P2 and below one lower, P1 stays", () => {
    expect(P({ severity: "critical", exposure: "local" }).priority).toBe("P3");
    expect(P({ severity: "high", exposure: "local" }).priority).toBe("P4");
    expect(P({ severity: "low", exposure: "local" }).priority).toBe("P4");
    expect(P({ kev: true, exposure: "local" }).priority).toBe("P1");
    expect(P({ kev: true, exposure: "local" }).reasons).not.toContain("exposure:local");
  });
  test("needs_review: at most P2", () => {
    const r = P({ kev: true, confidence: "needs_review" });
    expect(r.priority).toBe("P2");
    expect(r.reasons).toEqual(["kev", "needs_review"]);
    // N-01: never for a malicious package
    expect(P({ kind: "malicious", confidence: "needs_review" }).priority).toBe("P1");
    expect(P({ kind: "malicious", confidence: "needs_review" }).reasons).not.toContain("needs_review");
    expect(P({ severity: "medium", confidence: "needs_review" }).priority).toBe("P3");
  });
  test("corrections compose in the documented order", () => {
    // P2 (critical) -> dev P3 -> criticality high P2 -> local P3
    const r = P({ severity: "critical", dev: true, criticality: "high", exposure: "local" });
    expect(r.priority).toBe("P3");
    expect(r.reasons).toEqual(["severity:critical", "dev-relaxed", "criticality:high", "exposure:local"]);
    // P1 (kev) -> dev P2 -> high P1 -> local stays -> needs_review P2
    expect(P({ kev: true, dev: true, criticality: "high", exposure: "local", confidence: "needs_review" }).priority).toBe("P2");
  });
});

describe("N-01: floors no correction goes below", () => {
  const exposures = ["internet", "internal", "local"] as const;
  const crits = ["high", "normal", "low"] as const;
  const confs = ["confirmed", "needs_review"] as const;
  const sevs = ["critical", "high", "medium", "low", "unknown"] as const;
  test("malicious is P1 in every combination (dev, exposure, criticality, confidence, severity)", () => {
    for (const exposure of exposures)
      for (const criticality of crits)
        for (const confidence of confs)
          for (const severity of sevs)
            for (const dev of [false, true])
              for (const relaxDev of [false, true]) {
                const r = P({ kind: "malicious", exposure, criticality, confidence, severity, dev, relaxDev });
                expect({ exposure, criticality, confidence, severity, dev, relaxDev, p: r.priority }).toEqual({ exposure, criticality, confidence, severity, dev, relaxDev, p: "P1" });
              }
  });
  test("confirmed KEV is never below P2 in any combination", () => {
    for (const exposure of exposures)
      for (const criticality of crits)
        for (const severity of sevs)
          for (const dev of [false, true]) {
            const r = P({ kev: true, exposure, criticality, severity, dev, confidence: "confirmed" });
            expect(["P1", "P2"]).toContain(r.priority);
          }
    // the case that used to reach P3: dev-only dependency in a local project
    const r = P({ kev: true, dev: true, exposure: "local" });
    expect(r.priority).toBe("P2");
    expect(r.reasons).toEqual(["kev", "dev-relaxed"]);
  });
  test("other findings keep their corrections", () => {
    expect(P({ severity: "critical", dev: true, exposure: "local" }).priority).toBe("P4");
    expect(P({ kev: true, dev: true, exposure: "local", confidence: "needs_review" }).priority).toBe("P3");
  });
});

test("dueAt counts class days from firstSeen", () => {
  expect(dueAt("P1", 1000)).toBe(1000 + 3 * DAY);
  expect(dueAt("P2", 0)).toBe(14 * DAY);
  expect(dueAt("P3", 0)).toBe(60 * DAY);
  expect(dueAt("P4", 0)).toBeNull();
});
