// Windows build and edition to the endoflife.date cycle, so system_scan ("Sprawdź komputer") reports Windows end
// of support. Fixture: cycle ids of the windows and windows-server products from endoflife.date (11 Dec 2026).

import { describe, expect, test } from "bun:test";
import { windowsCycle } from "../../src/scan/inventory.ts";

const WINDOWS_CYCLES = new Set([
  "11-26h2-e", "11-26h2-w", "11-26h1-e", "11-26h1-w", "11-25h2-e", "11-25h2-w", "11-24h2-e", "11-24h2-e-lts", "11-24h2-iot-lts", "11-24h2-w",
  "11-23h2-e", "11-23h2-w", "10-22h2", "11-22h2-e", "11-22h2-w", "10-21h2-e", "10-21h2-e-lts", "10-21h2-iot-lts", "10-21h2-w", "11-21h2-e",
  "11-21h2-w", "10-21h1", "10-20h2-e", "10-20h2-w", "10-2004", "10-1909-e", "10-1909-w", "10-1903", "10-1809-e", "10-1809-e-lts", "10-1809-w",
  "10-1803-e", "10-1803-w", "10-1709-e", "10-1709-w", "10-1703-e", "10-1703-w", "10-1607-e", "10-1607-e-lts", "10-1607-w", "10-1511", "10-1507",
  "10-1507-e-lts",
]);
const SERVER_CYCLES = new Set(["2025", "23h2-ac", "2022", "20h2-sac", "2004-sac", "1909-sac", "1903-sac", "1809-sac", "2019", "1803-sac", "1709-sac", "2016", "2012-r2", "2012"]);

describe("windowsCycle: build and edition to the endoflife.date cycle", () => {
  const cases: Array<[number, string, string]> = [
    [26100, "Professional", "11-24h2-w"],
    [26100, "Core", "11-24h2-w"],
    [26100, "Enterprise", "11-24h2-e"],
    [26100, "Education", "11-24h2-e"],
    [26100, "IoTEnterprise", "11-24h2-e"],
    [26100, "EnterpriseS", "11-24h2-e-lts"],
    [26100, "IoTEnterpriseS", "11-24h2-iot-lts"],
    [26100, "ProfessionalEducation", "11-24h2-w"],
    [26200, "Professional", "11-25h2-w"],
    [26200, "EnterpriseN", "11-25h2-e"],
    [26300, "Professional", "11-26h2-w"],
    [28000, "Professional", "11-26h1-w"],
    [22631, "Core", "11-23h2-w"],
    [22631, "Enterprise", "11-23h2-e"],
    [22621, "Professional", "11-22h2-w"],
    [22000, "Professional", "11-21h2-w"],
    [19045, "Professional", "10-22h2"],
    [19045, "Enterprise", "10-22h2"],
    [19044, "Professional", "10-21h2-w"],
    [19044, "EnterpriseS", "10-21h2-e-lts"],
    [19044, "IoTEnterpriseS", "10-21h2-iot-lts"],
    [19043, "Professional", "10-21h1"],
    [19042, "Education", "10-20h2-e"],
    [17763, "EnterpriseS", "10-1809-e-lts"],
    [17763, "IoTEnterpriseS", "10-1809-e-lts"],
    [14393, "EnterpriseS", "10-1607-e-lts"],
    [10240, "Professional", "10-1507"],
    [10240, "EnterpriseS", "10-1507-e-lts"],
  ];

  test.each(cases)("build %d, %s -> %s (a real cycle)", (build, editionId, cycle) => {
    const w = windowsCycle({ build, editionId, displayVersion: "" });
    expect(w).toEqual({ product: "windows", cycle, major: build >= 22000 ? "11" : "10" });
    expect(WINDOWS_CYCLES.has(w.cycle)).toBe(true);
  });

  test("the build decides; DisplayVersion fills in for a build the table does not know", () => {
    expect(windowsCycle({ build: 26100, displayVersion: "25H2", editionId: "Professional" }).cycle).toBe("11-24h2-w");
    expect(windowsCycle({ build: 29999, displayVersion: "27H1", editionId: "Professional" }).cycle).toBe("11-27h1-w");
    expect(windowsCycle({ build: 29999, displayVersion: "garbage; rm", editionId: "Professional" }).cycle).toBe("11");
    expect(windowsCycle({ build: 0 }).cycle).toBe("10");
  });

  test("Windows Server maps to windows-server by build or product name", () => {
    const srv = (build: number, extra: Partial<Parameters<typeof windowsCycle>[0]> = {}) => windowsCycle({ build, editionId: "ServerStandard", productName: "Windows Server", ...extra });
    expect(srv(20348)).toEqual({ product: "windows-server", cycle: "2022", major: "server" });
    expect(srv(26100).cycle).toBe("2025");
    expect(srv(17763).cycle).toBe("2019");
    expect(srv(14393).cycle).toBe("2016");
    expect(srv(9600).cycle).toBe("2012-r2");
    expect(srv(25398, { editionId: "ServerDatacenterACor" }).cycle).toBe("23h2-ac");
    expect(windowsCycle({ build: 40000, editionId: "", productName: "Windows Server 2012 R2 Standard", installationType: "Server" }).cycle).toBe("2012-r2");
    expect(windowsCycle({ build: 20348, editionId: "ServerDatacenter", installationType: "Server Core" }).product).toBe("windows-server");
    for (const b of [20348, 26100, 17763, 14393, 9600, 9200, 25398, 19042]) expect(SERVER_CYCLES.has(srv(b).cycle)).toBe(true);
  });
});
