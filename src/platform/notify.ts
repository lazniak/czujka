// OS notifications. Text comes from a small dictionary keyed by notification code; every value from the
// database (package, project, id) is cleaned and passed to the OS as data: environment variables for PowerShell,
// argv for osascript and notify-send. Never thrown, rate limited.

import type { NotificationRow } from "../core/types.ts";
import type { PlatformEnv } from "./env.ts";
import { psArgs, windowsPowerShell } from "./env.ts";
import { cleanText, makeT } from "./lang.ts";
import { systemProgram, type Runner } from "./runner.ts";
import toastScript from "./windows/toast.ps1" with { type: "text" };

export const APP_ID = "HEXART.Czujka";

const PL = {
  "title.info": "Czujka",
  "title.warn": "Czujka: uwaga",
  "title.alert": "Czujka: alarm",
  "finding.new_p1": "Nowa pilna luka (P1). Termin naprawy: 3 dni.",
  "finding.new_p2": "Nowa ważna luka (P2). Termin naprawy: 14 dni.",
  "finding.new_p3": "Nowa luka (P3). Termin naprawy: 60 dni.",
  "finding.malicious": "Złośliwa paczka w projekcie. Usuń ją od razu.",
  "finding.malicious_closed": "Znalezisko złośliwej paczki zamknięte przez zmianę wpisu w źródle. Sprawdź paczkę w panelu.",
  "finding.overdue": "Minął termin naprawy.",
  "finding.risk_expired": "Wygasła akceptacja ryzyka. Znalezisko wraca jako otwarte.",
  "feed.failed": "Nie udało się pobrać źródła danych.",
  "feed.stale": "Dane źródła są nieaktualne.",
  "feed.mass_drop": "Źródło straciło nagle wiele wpisów. Zostały poprzednie dane. Decyzja w panelu.",
  "feed.cache_tampered": "Plik źródła w folderze cache został zmieniony poza Czujką. Dane nie zostały wczytane.",
  "selfcheck.failed": "Samokontrola nie przeszła. Sprawdź panel.",
  "notify.summary": "Kolejne powiadomienia: {count}. Szczegóły w panelu.",
  generic: "Nowe powiadomienie w panelu.",
};
const EN: typeof PL = {
  "title.info": "Czujka",
  "title.warn": "Czujka: warning",
  "title.alert": "Czujka: alert",
  "finding.new_p1": "New urgent vulnerability (P1). Fix within 3 days.",
  "finding.new_p2": "New important vulnerability (P2). Fix within 14 days.",
  "finding.new_p3": "New vulnerability (P3). Fix within 60 days.",
  "finding.malicious": "Malicious package in a project. Remove it now.",
  "finding.malicious_closed": "A malicious package finding was closed by a change of the source record. Check the package in the panel.",
  "finding.overdue": "A fix deadline has passed.",
  "finding.risk_expired": "An accepted risk expired. The finding is open again.",
  "feed.failed": "A data source could not be downloaded.",
  "feed.stale": "A data source is out of date.",
  "feed.mass_drop": "A data source suddenly lost many records. Previous data kept. Decide in the panel.",
  "feed.cache_tampered": "A source file in the cache folder was changed outside Czujka. The data was not loaded.",
  "selfcheck.failed": "Self-check failed. See the panel.",
  "notify.summary": "{count} more notifications. Details in the panel.",
  generic: "New notification in the panel.",
};
export const NOTIFY_DICT = { pl: PL, en: EN };

export const TITLE_MAX = 64;
export const BODY_MAX = 240;

export interface NotificationText {
  title: string;
  body: string;
  level: NotificationRow["level"];
}

/** Builds title and body. Values from params are cleaned (no control chars, short). */
export function notificationText(n: Pick<NotificationRow, "code" | "level" | "params">, lang: PlatformEnv["lang"]): NotificationText {
  const t = makeT(NOTIFY_DICT, lang);
  const key = (n.code in PL ? n.code : "generic") as keyof typeof PL;
  const p = n.params ?? {};
  const v = (k: string, max = 60) => cleanText(p[k], max);
  const pkg = v("package") ? (v("version", 30) ? `${v("package")} ${v("version", 30)}` : v("package")) : "";
  const details = [v("project"), pkg, v("id", 40) || v("advisory", 40), v("feed", 40)].filter(Boolean);
  const head = key === "notify.summary" ? t(key, { count: Number(p.count) || 0 }) : t(key);
  const level = n.level === "alert" || n.level === "warn" ? n.level : "info";
  return {
    title: cleanText(t(`title.${level}`), TITLE_MAX),
    body: cleanText(details.length ? `${head} ${details.join(", ")}` : head, BODY_MAX),
    level,
  };
}

/** argv-safe: tools that parse options must not see text starting with "-". */
function noLeadingDash(s: string): string {
  return s.startsWith("-") ? " " + s : s;
}

export interface NotifyDeps {
  env: PlatformEnv;
  runner: Runner;
  /** PNG for notify-send, ICO for the Windows balloon fallback. */
  iconPng: () => string | null;
  iconIco: () => string | null;
  now?: () => number;
  /** Minimum gap between two OS notifications. */
  minGapMs?: number;
}

/** The OS command for one notification. Exported for tests. */
export function notifyCommand(text: NotificationText, deps: NotifyDeps): { cmd: string; args: string[]; env?: Record<string, string> } | null {
  const { env } = deps;
  if (env.os === "win32") {
    return {
      cmd: windowsPowerShell(env),
      args: psArgs(toastScript),
      env: {
        CZUJKA_N_TITLE: text.title,
        CZUJKA_N_BODY: text.body,
        CZUJKA_N_LEVEL: text.level,
        CZUJKA_N_APPID: APP_ID,
        CZUJKA_N_ICON: deps.iconIco() ?? "",
      },
    };
  }
  if (env.os === "darwin") {
    // Text travels as argv into "on run argv"; it is never part of the AppleScript source.
    return {
      cmd: "/usr/bin/osascript",
      args: ["-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run", noLeadingDash(text.title), noLeadingDash(text.body)],
    };
  }
  const icon = deps.iconPng();
  const urgency = text.level === "alert" ? "critical" : text.level === "warn" ? "normal" : "low";
  return {
    cmd: systemProgram(deps.runner, "notify-send"),
    args: ["--app-name=Czujka", `--urgency=${urgency}`, ...(icon ? [`--icon=${icon}`] : []), "--", text.title, text.body],
  };
}

/** Returns notify(n): at most one OS notification per minGapMs; the rest are counted and sent as one summary. */
export function createNotifier(deps: NotifyDeps): { notify(n: NotificationRow): Promise<void>; flush(): Promise<void>; dispose(): void } {
  const now = deps.now ?? Date.now;
  const gap = deps.minGapMs ?? 10_000;
  let lastAt = -Infinity;
  let pending = 0;
  let pendingLevel: NotificationRow["level"] = "info";
  let timer: ReturnType<typeof setTimeout> | null = null;

  const send = async (text: NotificationText) => {
    try {
      const c = notifyCommand(text, deps);
      if (!c) return;
      await deps.runner.run(c.cmd, c.args, { env: c.env, timeoutMs: 20_000 });
    } catch {
      // notifications are best effort
    }
  };
  const flush = async () => {
    if (timer) clearTimeout(timer);
    timer = null;
    if (pending === 0) return;
    const count = pending;
    const level = pendingLevel;
    pending = 0;
    pendingLevel = "info";
    lastAt = now();
    await send(notificationText({ code: "notify.summary", level, params: { count } }, deps.env.lang));
  };
  const rank = { info: 0, warn: 1, alert: 2 } as const;
  return {
    async notify(n) {
      try {
        const t = now();
        if (t - lastAt >= gap && pending === 0) {
          lastAt = t;
          await send(notificationText(n, deps.env.lang));
          return;
        }
        pending++;
        if (rank[n.level] > rank[pendingLevel]) pendingLevel = n.level;
        if (!timer) {
          timer = setTimeout(() => void flush(), Math.max(0, gap - (t - lastAt)));
          (timer as { unref?: () => void }).unref?.();
        }
      } catch {
        // never throw
      }
    },
    flush,
    dispose() {
      if (timer) clearTimeout(timer);
      timer = null;
    },
  };
}
