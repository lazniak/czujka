// Hook input of `czujka hook claude-code` (stdin JSON). Kept apart from hook-post.ts so a SessionStart or
// UserPromptSubmit call does not load the scanner's parsers and rules.

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Hook input up to this size is parsed whatever the event (SessionStart and UserPromptSubmit are small). */
export const HOOK_INPUT_SMALL = 256 * 1024;
/** V-05: a PostToolUse input up to this size is parsed (a Write of a big lockfile carries the whole file). */
export const HOOK_INPUT_MAX = 64 * 1024 * 1024;

const POST_TOOL_USE = /"hook_event_name"\s*:\s*"PostToolUse"/;

/** The first `"key": "<string>"` of the JSON text at the top level of its quoting (a key quoted inside a string value is escaped). */
function sniff(raw: string, key: string): string | null {
  const m = new RegExp(`"${key}"\\s*:\\s*("(?:[^"\\\\]|\\\\.)*")`).exec(raw);
  if (!m) return null;
  try {
    const v: unknown = JSON.parse(m[1]!);
    return typeof v === "string" ? v : null;
  } catch {
    return null;
  }
}

/**
 * The hook input from stdin. Small input is parsed as it is. V-05: before, anything over 256 KB was dropped and the
 * call taken for a SessionStart, so a Write of a big lockfile was never checked and the agent heard nothing. Now a
 * PostToolUse up to HOOK_INPUT_MAX is parsed, and a bigger one gives its event, tool and file (inputTooLarge), so
 * the hook can say it did not check the edit. Unparsable input is an empty object (the old behaviour).
 */
export function parseHookInput(raw: string): { input: Record<string, unknown>; inputTooLarge: boolean } {
  const parse = (): Record<string, unknown> => {
    try {
      const v: unknown = raw.trim() ? JSON.parse(raw) : {};
      return isObj(v) ? v : {};
    } catch {
      return {};
    }
  };
  if (raw.length <= HOOK_INPUT_SMALL) return { input: parse(), inputTooLarge: false };
  if (!POST_TOOL_USE.test(raw)) return { input: {}, inputTooLarge: false };
  if (raw.length <= HOOK_INPUT_MAX) return { input: parse(), inputTooLarge: false };
  const filePath = sniff(raw, "file_path");
  return {
    input: { hook_event_name: "PostToolUse", cwd: sniff(raw, "cwd"), tool_name: sniff(raw, "tool_name"), tool_input: filePath === null ? {} : { file_path: filePath } },
    inputTooLarge: true,
  };
}
