// The agents' tool vocabulary, for the guards (protect.ts, the secret reads
// in redact.ts) and swap-back: Claude Code, Pi, and Codex.
//
// Swap-back goes by name alone: real values reach only tools known to run on
// this machine. The guards also go by shape: arguments that look like a shell
// command or a file write are checked whatever the tool is called, so a
// harness whose names are not listed here does not slip past them.

import path from "node:path";
import { candidatePaths } from "../engine/core.ts";

// Codex: shell {command: argv}, exec_command {cmd}; IDE/MCP shell aliases.
export const BASH_TOOLS = new Set([
  "bash",
  "Bash",
  "shell",
  "exec_command",
  "run_command",
  "run_shell_command",
  "terminal",
  "execute_command",
]);
// Codex: apply_patch, freeform (a custom tool) or {input: patch}.
export const WRITE_TOOLS = new Set([
  "write",
  "edit",
  "Write",
  "Edit",
  "MultiEdit",
  "NotebookEdit",
  "apply_patch",
  "write_file",
  "edit_file",
  "create_file",
  "replace_file_content",
  "multi_replace_file_content",
]);
export const LOCAL_TOOLS = new Set([
  ...WRITE_TOOLS,
  "read",
  "grep",
  "find",
  "ls",
  "search_files",
  "Read",
  "Glob",
  "Grep",
  "LS",
  "read_file",
  "view_file",
  "list_dir",
  "find_by_name",
  "grep_search",
]);

// An MCP server's tool. Claude Code and Codex qualify the name as
// mcp__server__tool; older Codex wrote server__tool. No built-in tool of
// either harness has a double underscore, so that is the mark.
export function isMcpTool(name: string): boolean {
  return name.includes("__");
}

// pi-claude-code hands Pi's own tools to the Claude Code CLI as an in-process
// MCP server named "pi", so Claude calls mcp__pi__bash, mcp__pi__read. Pi runs
// them on this machine like any other of its tools: without this they count
// as an MCP server's, a home directory's stand-in is never swapped back
// (cd fails on a path that pwd shows exists), and the call is refused.
const PI_RELAY_PREFIX = "mcp__pi__";

// The name a tool is judged by: Pi's own name for one of its tools.
export function localToolName(name: string): string {
  return name.startsWith(PI_RELAY_PREFIX) ? name.slice(PI_RELAY_PREFIX.length) : name;
}

const SHELLS = new Set(["bash", "sh", "zsh", "dash", "ksh"]);

function quoteWord(word: string): string {
  return /^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replace(/'/g, `'\\''`)}'`;
}

// ["bash", "-lc", script] runs the script; any other argv is one command.
function argvLine(argv: string[]): string {
  if (argv.length >= 3 && SHELLS.has(path.basename(argv[0]!)) && /^-\w*c$/.test(argv[1]!))
    return argv[2]!;
  return argv.map(quoteWord).join(" ");
}

// A shell call's command line: {command: "…"} (Claude, Pi), {command: argv}
// (Codex shell), {cmd: "…"} (Codex exec_command), {script: "…"}. Undefined
// for anything else.
export function shellCommand(args: unknown): string | undefined {
  if (!args || typeof args !== "object" || Array.isArray(args)) return undefined;
  const record = args as Record<string, unknown>;
  for (const key of ["command", "cmd", "script"]) {
    const value = record[key];
    if (typeof value === "string") return value;
    if (Array.isArray(value) && value.length > 0 && value.every((word) => typeof word === "string"))
      return argvLine(value as string[]);
  }
  return undefined;
}

// Files an apply_patch envelope adds, changes, deletes or moves to.
const PATCH_FILE = /^\*\*\* (?:(?:Add|Update|Delete) File|Move to): (.+)$/gm;

export function patchPaths(patch: string): string[] {
  return [...patch.matchAll(PATCH_FILE)].map((match) => match[1]!.trim());
}

// Keys only a file write or edit carries.
export const WRITE_KEYS = [
  "content",
  "new_string",
  "old_string",
  "edits",
  "new_source",
  "patch",
  "replacement",
  "Replacement",
  "Content",
  "CodeContent",
];

// The files a call writes, or undefined when it is not a write. A freeform
// call's arguments are its raw input (an apply_patch envelope).
export function writeTargets(toolName: string, args: unknown): string[] | undefined {
  if (typeof args === "string")
    return args.includes("*** Begin Patch") ? patchPaths(args) : undefined;
  if (!args || typeof args !== "object" || Array.isArray(args)) return undefined;
  const record = args as Record<string, unknown>;
  if (!WRITE_TOOLS.has(toolName) && !WRITE_KEYS.some((key) => key in record)) return undefined;
  const patches = ["input", "patch"].flatMap((key) =>
    typeof record[key] === "string" ? patchPaths(record[key] as string) : [],
  );
  return [...candidatePaths(record), ...patches];
}
