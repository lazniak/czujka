import { describe, expect, test } from "bun:test";
import type { NotificationRow } from "../../src/core/types.ts";
import { fakeEnv } from "../../src/platform/env.ts";
import { BODY_MAX, NOTIFY_DICT, createNotifier, notificationText, notifyCommand, type NotifyDeps } from "../../src/platform/notify.ts";
import { placeholders } from "../../src/platform/lang.ts";
import { createFakeRunner } from "../../src/platform/runner.ts";

const HOSTILE = ['"; Remove-Item -Recurse C:\\ ; "', "$(rm -rf ~)", "`calc`", "it's \"quoted\"", "line1\nline2\r\n-- --icon=/etc/passwd", "\u202eevil", "' & display dialog \"x\" & '"];

function row(params: Record<string, string | number>, over: Partial<NotificationRow> = {}): NotificationRow {
  return { id: 1, ts: 0, level: "alert", code: "finding.new_p1", projectId: null, findingId: null, params, readAt: null, ...over };
}

function deps(os: "win32" | "linux" | "darwin", runner = createFakeRunner()): NotifyDeps & { runner: ReturnType<typeof createFakeRunner> } {
  return { env: fakeEnv("/tmp/x", os), runner, iconPng: () => "/data/app/icon-256.png", iconIco: () => "C:\\data\\app\\icon.ico", minGapMs: 10_000 };
}

describe("notification text", () => {
  test("built from the dictionary, values cleaned and cut", () => {
    const t = notificationText(row({ project: "shop\nfront", package: "lodash", version: "4.17.20", id: "GHSA-35jh-r3h4-6jhm" }), "pl");
    expect(t.title).toBe("Czujka: alarm");
    expect(t.body).toBe("Nowa pilna luka (P1). Termin naprawy: 3 dni. shop front, lodash 4.17.20, GHSA-35jh-r3h4-6jhm");
    const long = notificationText(row({ package: "x".repeat(1000) }), "en");
    expect(long.body.length).toBeLessThanOrEqual(BODY_MAX);
    expect(notificationText(row({}, { code: "something.unknown", level: "info" }), "en")).toEqual({ title: "Czujka", body: "New notification in the panel.", level: "info" });
  });

  test("no control characters survive", () => {
    for (const h of HOSTILE) {
      const t = notificationText(row({ package: h, project: h }), "en");
      // eslint-disable-next-line no-control-regex
      expect(t.body).not.toMatch(/[\u0000-\u001f\u007f\u202e]/);
      expect(t.title).not.toMatch(/[\n\r]/);
    }
  });

  test("PL and EN dictionaries have the same keys and placeholders, and no dashes as punctuation", () => {
    expect(Object.keys(NOTIFY_DICT.pl).sort()).toEqual(Object.keys(NOTIFY_DICT.en).sort());
    for (const k of Object.keys(NOTIFY_DICT.pl) as Array<keyof typeof NOTIFY_DICT.pl>) {
      expect(placeholders(NOTIFY_DICT.pl[k])).toEqual(placeholders(NOTIFY_DICT.en[k]));
      expect(NOTIFY_DICT.pl[k]).not.toMatch(/ [-–—] |—/);
      expect(NOTIFY_DICT.en[k]).not.toMatch(/ [-–—] |—/);
    }
  });
});

describe("OS commands never carry data inside script text", () => {
  for (const h of HOSTILE) {
    test(`windows: ${JSON.stringify(h).slice(0, 30)}`, () => {
      const d = deps("win32");
      const text = notificationText(row({ package: h, project: h }), "en");
      const c = notifyCommand(text, d)!;
      expect(c.cmd.toLowerCase()).toEndWith("powershell.exe");
      const i = c.args.indexOf("-EncodedCommand");
      expect(i).toBeGreaterThan(-1);
      const script = Buffer.from(c.args[i + 1]!, "base64").toString("utf16le");
      // The script is the same constant for every notification.
      const other = notifyCommand(notificationText(row({ package: "a" }), "en"), d)!;
      expect(other.args).toEqual(c.args);
      for (const part of ["Remove-Item", "rm -rf", "calc", "evil", "display dialog"]) {
        expect(script).not.toContain(part);
        expect(c.args.join(" ")).not.toContain(part);
      }
      expect(c.env!.CZUJKA_N_BODY).toContain(text.body.slice(0, 20));
      expect(c.env!.CZUJKA_N_APPID).toBe("HEXART.Czujka");
    });

    test(`linux: ${JSON.stringify(h).slice(0, 30)}`, () => {
      const text = notificationText(row({ package: h }), "en");
      const c = notifyCommand(text, deps("linux"))!;
      expect(c.cmd).toBe("/usr/bin/notify-send");
      const sep = c.args.indexOf("--");
      expect(sep).toBeGreaterThan(0);
      // Everything before "--" is ours; data only after it.
      expect(c.args.slice(0, sep).join(" ")).not.toContain("passwd");
      expect(c.args.slice(sep + 1)).toEqual([text.title, text.body]);
      expect(c.args).toContain("--urgency=critical");
    });

    test(`macos: ${JSON.stringify(h).slice(0, 30)}`, () => {
      const text = notificationText(row({ package: h }), "en");
      const c = notifyCommand(text, deps("darwin"))!;
      expect(c.cmd).toBe("/usr/bin/osascript");
      const scriptParts = c.args.filter((_, i) => c.args[i - 1] === "-e");
      expect(scriptParts).toEqual(["on run argv", "display notification (item 2 of argv) with title (item 1 of argv)", "end run"]);
      expect(c.args.slice(-2).map((s) => s.trimStart())).toEqual([text.title.trimStart(), text.body.trimStart()]);
      expect(c.args.slice(-2).every((s) => !s.startsWith("-"))).toBe(true);
    });
  }
});

describe("rate limit", () => {
  test("one notification per window, the rest as one summary", async () => {
    let now = 1_000_000;
    const runner = createFakeRunner();
    const n = createNotifier({ ...deps("linux", runner), now: () => now });
    await n.notify(row({ package: "a" }));
    await n.notify(row({ package: "b" }));
    await n.notify(row({ package: "c" }, { level: "warn" }));
    expect(runner.calls.length).toBe(1);
    now += 10_000;
    await n.flush();
    expect(runner.calls.length).toBe(2);
    const last = runner.calls[1]!.args;
    expect(last[last.length - 1]).toBe("2 more notifications. Details in the panel.");
    n.dispose();
  });

  test("a failing OS tool never throws", async () => {
    const runner = createFakeRunner(() => {
      throw new Error("boom");
    });
    const n = createNotifier(deps("linux", runner));
    await expect(n.notify(row({}))).resolves.toBeUndefined();
    n.dispose();
  });
});
