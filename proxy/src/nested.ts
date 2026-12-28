// The commands a shell command runs from inside itself: a substitution, the
// string handed to a shell or eval, text piped into one. The guards read each
// as a command of its own, or `sh -c 'git push -f'` would be a call to sh.

const RUNS_STDIN = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish"]);
const PRINTS = new Set(["echo", "printf"]);

// The offset of the ) that closes the one already open at `from`.
function closing(command: string, from: number): number {
  let depth = 1;
  let quote = "";
  for (let i = from; i < command.length; i++) {
    const c = command[i];
    if (c === "\\" && quote !== "'") i++;
    else if (quote) quote = c === quote ? "" : quote;
    else if (c === "'" || c === '"') quote = c;
    else if (c === "(") depth++;
    else if (c === ")" && --depth === 0) return i;
  }
  return command.length;
}

// The bodies of $(…) and backticks, which run even inside double quotes and
// not at all inside single ones.
export function substitutions(command: string): string[] {
  const out: string[] = [];
  let double = false;
  for (let i = 0; i < command.length; i++) {
    const c = command[i];
    if (c === "\\") i++;
    else if (c === '"') double = !double;
    else if (c === "'" && !double) {
      const end = command.indexOf("'", i + 1);
      i = end < 0 ? command.length : end;
    } else if (c === "$" && command[i + 1] === "(") {
      const end = closing(command, i + 2);
      out.push(command.slice(i + 2, end));
      i = end;
    } else if (c === "`") {
      let end = i + 1;
      while (end < command.length && command[end] !== "`") end += command[end] === "\\" ? 2 : 1;
      out.push(command.slice(i + 1, end));
      i = end;
    }
  }
  return out;
}

// The script a command hands to a shell: `-c 'script'`, eval's words, or
// what `previous` printed into it.
export function scripts(argv: string[], previous: string[]): string[] {
  const [name = "", ...args] = argv;
  if (name === "eval") return args.length ? [args.join(" ")] : [];
  if (!RUNS_STDIN.has(name)) return [];
  const flag = args.findIndex((arg) => /^-[a-z]*c$/.test(arg));
  if (flag >= 0) return args[flag + 1] ? [args[flag + 1]!] : [];
  if (args.some((arg) => !arg.startsWith("-"))) return [];
  const [printer = "", ...printed] = previous;
  return PRINTS.has(printer) ? [printed.filter((arg) => !/^-[neE]+$/.test(arg)).join(" ")] : [];
}

// The tool calls a codemode script makes. The harness runs them itself, so the
// script is the one place to see them. Only what is written out is read: a
// command built at run time is not.
const SCRIPT_CALL = /\btools(?:\.([\w$]+)|\[\s*["']([^"']+)["']\s*\])\s*\(/g;
const SCRIPT_COMMAND =
  /\bcommand["']?\s*:\s*("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)/g;
const ESCAPES: Record<string, string> = { n: "\n", t: "\t", r: "\r" };

export interface ScriptCall {
  tool: string;
  args: Record<string, string>;
}

export function scriptCalls(toolName: string, args: unknown): ScriptCall[] {
  if (toolName !== "codemode" || !args || typeof args !== "object") return [];
  const code = (args as Record<string, unknown>).code;
  if (typeof code !== "string") return [];
  const commands = [...code.matchAll(SCRIPT_COMMAND)].map(([, literal]) => ({
    tool: "bash",
    args: {
      command: literal!.slice(1, -1).replace(/\\(.)/gs, (_, c: string) => ESCAPES[c] ?? c),
    },
  }));
  const named = [...code.matchAll(SCRIPT_CALL)]
    .map(([, dotted, quoted]) => ({ tool: dotted ?? quoted!, args: {} }))
    .filter(({ tool }) => tool !== "bash");
  return [...commands, ...named];
}
