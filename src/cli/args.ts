// Small argument parser: positionals, --flag, --flag=value, --flag value, -h, and "--" to end options.

export type FlagKind = "bool" | "string";

export interface CommandSpec {
  flags: Record<string, FlagKind>;
  /** Allowed number of positionals after the command name. */
  min: number;
  max: number;
}

export interface Parsed {
  command: string | null;
  positionals: string[];
  flags: Record<string, string | boolean>;
}

export class UsageError extends Error {
  constructor(
    public readonly key: string,
    public readonly params: Record<string, string | number> = {},
  ) {
    super(key);
  }
}

export const GLOBAL_FLAGS: Record<string, FlagKind> = { json: "bool", help: "bool", "no-color": "bool" };

export function parseArgs(argv: string[], specs: Record<string, CommandSpec>): Parsed {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  let command: string | null = null;
  let spec: CommandSpec | null = null;
  let rest = false;
  const pending: Array<[string, string | undefined]> = [];

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (!rest && a === "--") {
      rest = true;
      continue;
    }
    if (!rest && (a === "-h" || a === "-?")) {
      flags.help = true;
      continue;
    }
    if (!rest && a.startsWith("--") && a.length > 2) {
      const eq = a.indexOf("=");
      const name = eq > 0 ? a.slice(2, eq) : a.slice(2);
      const inline = eq > 0 ? a.slice(eq + 1) : undefined;
      const kind = GLOBAL_FLAGS[name] ?? spec?.flags[name];
      if (!kind) {
        // Flags may come before the command name: check them once the command is known.
        if (!command) {
          pending.push([a, argv[i + 1]]);
          continue;
        }
        throw new UsageError("usage.unknown_flag", { flag: `--${name}` });
      }
      if (kind === "bool") {
        if (inline !== undefined && inline !== "true" && inline !== "false") throw new UsageError("usage.flag_no_value", { flag: `--${name}` });
        flags[name] = inline === undefined ? true : inline === "true";
      } else {
        const v = inline ?? argv[++i];
        if (v === undefined || (inline === undefined && v.startsWith("--"))) throw new UsageError("usage.flag_needs_value", { flag: `--${name}` });
        flags[name] = v;
      }
      continue;
    }
    if (!rest && a.startsWith("-") && a.length > 1 && !/^-\d/.test(a)) throw new UsageError("usage.unknown_flag", { flag: a });
    if (command === null) {
      command = a;
      spec = specs[a] ?? null;
      if (!spec) throw new UsageError("usage.unknown_command", { command: a });
      continue;
    }
    positionals.push(a);
  }
  for (const [a] of pending) {
    const eq = a.indexOf("=");
    const name = eq > 0 ? a.slice(2, eq) : a.slice(2);
    const kind = spec?.flags[name];
    if (!kind) throw new UsageError("usage.unknown_flag", { flag: `--${name}` });
    if (kind === "bool") flags[name] = true;
    else throw new UsageError("usage.flag_after_command", { flag: `--${name}` });
  }
  if (spec && !flags.help) {
    if (positionals.length < spec.min) throw new UsageError("usage.missing_argument", { command: command! });
    if (positionals.length > spec.max) throw new UsageError("usage.too_many_arguments", { command: command! });
  }
  return { command, positionals, flags };
}
