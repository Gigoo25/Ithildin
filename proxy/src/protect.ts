// Changes an agent must not make without the user's say-so.
//
// The secret-read guards withhold what a call printed; the call itself runs.
// So an agent could still rewrite Ithildin's rules blind, point models.json
// or Claude's settings at a route that skips the proxy, or delete .git and the
// history with it. A tool call that would change one of those is dropped
// before the harness runs it, unless the typed prompt behind it carries
// [allow-protected].
//
// Protected:
// - Ithildin's config and state (~/.config/ithildin and its state dir with
//   the stand-in keys, under the old names too) and the repo files those
//   links point at;
// - where agents send requests: Pi's models.json/settings.json, Claude's
//   ~/.claude.json, ~/.claude/settings.json and any .claude/settings*.json
//   (env can set ANTHROPIC_BASE_URL), opencode's opencode.json, Codex's
//   config.toml and auth.json, and the shell startup files an exported
//   base URL would go in;
// - git history: any path inside .git, removing a repo or a directory above
//   one (rm, mv, a deleting find, xargs rm over a find, rsync --delete), and
//   git commands that discard commits or refs;
// - the paths the user lists under guard.protect (policy.ts).
//
// Like the read guards this is lexical, not a sandbox: paths computed at run
// time ($(...), eval, a script that edits the file) are out of scope, and
// changes to the proxy's own source take a rebuild to matter.

import { existsSync, readdirSync, realpathSync } from "node:fs";
import path from "node:path";
import { canonicalPath, commandPathCandidates, globRegExp } from "../engine/core.ts";
import { NAME, setting } from "../engine/lib/names.ts";
import { joinLines } from "../engine/lib/swap-back.ts";
import { scripts, substitutions } from "./nested.ts";
import { guardPolicy } from "./policy.ts";
import { shellCommand, writeTargets } from "./tools.ts";

export type ProtectedKind = "config" | "git";

// What was refused, and a safer way to the same end when there is one: an
// agent told only "no" tries other spellings until one gets past.
export interface ProtectedFinding {
  kind: ProtectedKind;
  remedy?: string;
}

// How a notice names the tag that lifts it: for this prompt, or the session.
// One wording, so every notice offers both the same way.
export function allowHint(tag: string): string {
  return `[allow-${tag}] in their prompt, or [allow-${tag}:session] for the rest of the session`;
}

export function protectedBlocked(kind: ProtectedKind, remedy?: string): string {
  const what =
    kind === "git" ? "would delete or rewrite git history" : "would change protected configuration";
  return (
    `Not run: this call ${what}, so nothing was changed. ${remedy ? `${remedy} ` : ""}` +
    `Do not look for another command that makes the same change. If it is intended, ask the ` +
    `user to include ${allowHint("protected")}.`
  );
}

const CONFIG_REMEDY = "Show the user the change you want and let them make it.";
const REMOVE_REMEDY = "Remove the files you mean by name, inside the repository.";

function expandHome(filePath: string): string {
  const home = process.env.HOME ?? "";
  if (filePath === "~" || filePath === "$HOME" || filePath === "${HOME}") return home;
  if (filePath.startsWith("~/")) return `${home}${filePath.slice(1)}`;
  if (filePath.startsWith("$HOME/")) return `${home}${filePath.slice(5)}`;
  if (filePath.startsWith("${HOME}/")) return `${home}${filePath.slice(7)}`;
  return filePath;
}

function real(filePath: string): string | undefined {
  try {
    return realpathSync(filePath);
  } catch {
    return undefined;
  }
}

// Recomputed per call: a few stats, and links added since start count.
// Directories: the home-side ones, where they point, and where each file in
// them points (the repo directory Home Manager links config.json from).
function protectedRoots(): { dirs: string[]; files: string[] } {
  const home = process.env.HOME ?? "";
  const config = process.env.XDG_CONFIG_HOME || path.join(home, ".config");
  const state = process.env.XDG_STATE_HOME || path.join(home, ".local", "state");
  const dirs = new Set<string>();
  const files = new Set<string>();
  for (const dir of new Set([
    path.join(config, NAME),
    path.join(home, ".config", NAME),
    path.join(state, NAME),
  ])) {
    dirs.add(dir);
    const resolved = real(dir);
    if (!resolved) continue;
    dirs.add(resolved);
    let names: string[] = [];
    try {
      names = readdirSync(resolved);
    } catch {
      continue;
    }
    for (const name of names) {
      const target = real(path.join(resolved, name));
      if (target && target !== path.join(resolved, name)) dirs.add(path.dirname(target));
    }
  }
  const data = process.env.XDG_DATA_HOME || path.join(home, ".local", "share");
  const overrides = ["CONFIG", "ROUTES", "GENERALIZE", "PROXY_KEY_FILE", "ALIAS_KEY_FILE"]
    .map((key) => setting(key))
    .filter((value): value is string => Boolean(value));
  for (const file of [
    path.join(home, ".pi", "agent", "models.json"),
    path.join(home, ".pi", "agent", "settings.json"),
    path.join(home, ".claude", "settings.json"),
    path.join(home, ".claude.json"),
    path.join(config, "opencode", "opencode.json"),
    path.join(config, "opencode", "opencode.jsonc"),
    path.join(data, "opencode", "auth.json"),
    path.join(home, ".local", "share", "opencode", "auth.json"),
    path.join(home, ".codex", "config.toml"),
    path.join(home, ".codex", "auth.json"),
    ...[".bashrc", ".bash_profile", ".profile", ".zshrc", ".zshenv", ".zprofile"].map((name) =>
      path.join(home, name),
    ),
    path.join(config, "fish", "config.fish"),
    ...overrides,
  ]) {
    files.add(file);
    const resolved = real(file);
    if (resolved) files.add(resolved);
  }
  // A listed path may be a file or a directory; as a directory root it
  // covers both.
  for (const listed of guardPolicy().protect) {
    const absolute = path.resolve(home, expandHome(listed));
    dirs.add(absolute);
    const resolved = real(absolute);
    if (resolved) dirs.add(resolved);
  }
  return { dirs: [...dirs], files: [...files] };
}

function within(file: string, root: string): boolean {
  return file === root || file.startsWith(`${root}/`);
}

// The spellings a path can reach: as written, through its links, and through
// its parent's links (a new file in a linked directory has no realpath yet).
function spellings(filePath: string, cwd: string, folder = real): string[] {
  const lexical = path.resolve(cwd, expandHome(filePath.replace(/^@/, "")));
  const parent = folder(path.dirname(lexical));
  // Nothing in a folder that is not there has another spelling.
  if (!parent) return [lexical];
  return [
    ...new Set([lexical, canonicalPath(lexical, "/"), path.join(parent, path.basename(lexical))]),
  ];
}

const CLAUDE_SETTINGS = /(?:^|\/)(?:\.claude\/settings(?:\.[\w-]+)?\.json|\.mcp\.json)$/;

function protectedPath(
  filePath: string,
  cwd: string,
  roots: ReturnType<typeof protectedRoots>,
  folder = real,
): ProtectedKind | undefined {
  if (!filePath) return;
  for (const spelling of spellings(filePath, cwd, folder)) {
    if (spelling.split("/").includes(".git")) return "git";
    if (CLAUDE_SETTINGS.test(spelling)) return "config";
    if (roots.files.includes(spelling) || roots.dirs.some((dir) => within(spelling, dir)))
      return "config";
  }
  return undefined;
}

// Removing or moving a directory takes what is below it: a repo (its .git)
// or a protected directory or file.
function holdsProtected(
  filePath: string,
  cwd: string,
  roots: ReturnType<typeof protectedRoots>,
  folder = real,
): ProtectedKind | undefined {
  for (const spelling of spellings(filePath, cwd, folder)) {
    if (existsSync(path.join(spelling, ".git"))) return "git";
    if ([...roots.dirs, ...roots.files].some((root) => within(root, spelling))) return "config";
  }
  return undefined;
}

// ── bash ────────────────────────────────────────────────────────────────────

// Quoted text blanked, same length, so splitting and redirect checks do not
// trip on a ; or > inside a string.
export function maskQuotes(command: string): string {
  // An escaped quote opens nothing, so it is matched first and left alone.
  return command.replace(/\\.|'[^']*'|"(?:[^"\\]|\\.)*"/gs, (quoted) =>
    quoted[0] === "\\" ? quoted : quoted[0] + "_".repeat(quoted.length - 2) + quoted[0],
  );
}

// Programs whose heredoc body runs as commands.
const SHELLS = new Set(["bash", "sh", "zsh", "dash", "ksh", "fish", "ssh", "eval", "source", "."]);
const HEREDOC_OPERATOR = /(?<!<)<<(?!<)(-?)/g;
const HEREDOC_WORD = /^\s*(['"]?)([^\s'"<>;|&()]+)\1/;

// Heredoc bodies taken out: text fed to cat or python is data, and read as
// shell it tripped the guard (a regex's .*? globbed to .git). A body a shell
// on the same line reads stays in, as do the header and everything after.
// Unterminated, the body runs to the end, as in bash.
export function heredocsAsData(command: string): string {
  const out: string[] = [];
  const pending: Array<{ word: string; tabs: boolean; keep: boolean }> = [];
  let script: string[] = [];
  const flush = () => {
    if (script.length) out.push(...heredocsAsData(script.join("\n")).split("\n"));
    script = [];
  };
  for (const line of command.split("\n")) {
    const body = pending[0];
    if (body) {
      if ((body.tabs ? line.replace(/^\t+/, "") : line) === body.word) {
        flush();
        if (body.keep) out.push(line);
        pending.shift();
      } else if (body.keep) script.push(line);
      continue;
    }
    out.push(line);
    const keep = segments(line).some((segment) => SHELLS.has(program(segment)[0] ?? ""));
    for (const match of maskQuotes(line).matchAll(HEREDOC_OPERATOR)) {
      const word = HEREDOC_WORD.exec(line.slice(match.index! + match[0].length))?.[2];
      if (word) pending.push({ word, tabs: match[1] === "-", keep });
    }
  }
  flush();
  return out.join("\n");
}

// Whether a segment hands a shell a script that only prints: `sh -c 'echo x'`.
// Its words are then text, unless something on the line could run the output.
function onlyPrints(argv: string[], command: string): boolean {
  const [script] = scripts(argv, []);
  if (script === undefined || /[|<>`]|\$\(/.test(command.replace(/'[^']*'/g, "''"))) return false;
  if (/[<>`|]|\$\(/.test(script)) return false;
  return segments(script).every((part) => /^(echo|printf)$/.test(program(part)[0] ?? ""));
}

export function segments(command: string): string[] {
  const masked = maskQuotes(command).replace(/\d*>&\d+|&>/g, (match) => "_".repeat(match.length));
  const out: string[] = [];
  let start = 0;
  for (const match of masked.matchAll(/\|\||&&|[;|&\n()]/g)) {
    out.push(command.slice(start, match.index));
    start = match.index! + match[0].length;
  }
  out.push(command.slice(start));
  return out.map((segment) => segment.trim()).filter(Boolean);
}

// A word as the program gets it: g""it, \git and 'git' are all git.
function unquote(word: string): string {
  return word.replace(
    /'([^']*)'|"((?:[^"\\]|\\.)*)"|\\(.)/gs,
    (_, single?: string, double?: string, escaped?: string) =>
      single ?? double?.replace(/\\(["\\$`])/g, "$1") ?? escaped!,
  );
}

function words(segment: string): string[] {
  return (segment.match(/(?:"(?:[^"\\]|\\.)*"|'[^']*'|\\.|[^\s<>"'\\])+/g) ?? []).map(unquote);
}

// Shell keywords a loop or test body starts with once `;` has split it off
// (`do head x`).
const KEYWORDS = new Set(["{", "!", "do", "then", "else", "elif", "if", "while", "until"]);

// Programs that run the command after them: the options of each that take a
// value, and how many operands come before the command.
const WRAPPERS: Record<string, { values: Set<string>; operands?: number }> = {
  sudo: { values: new Set(["-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U"]) },
  doas: { values: new Set(["-u", "-C"]) },
  env: { values: new Set(["-u", "-C", "--unset", "--chdir"]) },
  command: { values: new Set() },
  exec: { values: new Set(["-a"]) },
  time: { values: new Set(["-o", "-f"]) },
  nice: { values: new Set(["-n", "--adjustment"]) },
  nohup: { values: new Set() },
  setsid: { values: new Set() },
  stdbuf: { values: new Set(["-i", "-o", "-e"]) },
  ionice: { values: new Set(["-c", "-n", "-p"]) },
  timeout: { values: new Set(["-s", "-k", "--signal", "--kill-after"]), operands: 1 },
};

// The program and its arguments, past assignments and wrappers.
export function program(segment: string): string[] {
  const list = words(segment);
  let i = 0;
  while (i < list.length) {
    const word = list[i]!;
    if (/^[A-Za-z_]\w*=/.test(word) || KEYWORDS.has(word)) {
      i++;
      continue;
    }
    const name = path.basename(word);
    const wrapper = Object.hasOwn(WRAPPERS, name) ? WRAPPERS[name] : undefined;
    // `command -v git` asks where git is and runs nothing.
    if (!wrapper || (name === "command" && /^-[vV]/.test(list[i + 1] ?? ""))) break;
    i++;
    while (list[i]?.startsWith("-")) i += wrapper.values.has(list[i]!) ? 2 : 1;
    i += wrapper.operands ?? 0;
  }
  return list.slice(i).map((word, j) => (j === 0 ? path.basename(word) : word));
}

export interface Command {
  segment: string;
  argv: string[];
}

// How far a command may nest before the guards stop looking.
const NESTING_MAX = 4;

// Every command a command line runs: its own, and those inside them.
// Heredoc bodies fed to anything but a shell are data, not commands.
export function commandsIn(command: string, depth = 0): Command[] {
  const text = heredocsAsData(joinLines(command));
  const out = segments(text).map((segment) => ({ segment, argv: program(segment) }));
  if (depth >= NESTING_MAX) return out;
  const inner = substitutions(text);
  out.forEach(({ argv }, i) => {
    const before = out[i - 1]?.argv ?? [];
    const [wrapped] = scripts(before, []);
    inner.push(...scripts(argv, wrapped === undefined ? before : program(wrapped)));
    if (argv[0] === "xargs") out.push({ segment: argv.join(" "), argv: xargsProgram(argv) });
    if (argv[0] === "find") out.push(...findPrograms(argv));
  });
  return out.concat(inner.flatMap((script) => commandsIn(script, depth + 1)));
}

function writesRedirect(segment: string): boolean {
  const masked = maskQuotes(segment).replace(/\d*>&\d+|(?:&|\d)?>>?\s*\/dev\/null\b/g, "");
  return />/.test(masked);
}

const READ_ONLY = new Set([
  "cat",
  "head",
  "tail",
  "less",
  "more",
  "bat",
  "grep",
  "egrep",
  "fgrep",
  "rg",
  "ag",
  "jq",
  "yq",
  "stat",
  "ls",
  "tree",
  "readlink",
  "realpath",
  "file",
  "wc",
  "diff",
  "cmp",
  "test",
  "[",
  "echo",
  "printf",
  "true",
  "pwd",
  "cd",
  "which",
  "type",
  "sha256sum",
  "sha1sum",
  "md5sum",
  "b2sum",
  "du",
  "df",
  "sort",
  "uniq",
  "cut",
  "tr",
  "column",
  "nl",
  "od",
  "xxd",
  "hexdump",
  "basename",
  "dirname",
  "fold",
  "paste",
  "strings",
  "tac",
  "rev",
  "comm",
  "join",
  "expand",
  "fmt",
  "base64",
  "read",
  "sleep",
  "date",
  // Loop and test syntax around a body that is checked on its own.
  "for",
  "case",
  "done",
  "fi",
  "esac",
  "}",
]);
// add and commit record the file as it is; they do not change it.
const GIT_READ_ONLY = new Set([
  "status",
  "log",
  "show",
  "diff",
  "blame",
  "ls-files",
  "ls-tree",
  "rev-parse",
  "grep",
  "cat-file",
  "shortlog",
  "describe",
  "add",
  "commit",
]);

const GIT_VAL_OPT = /^-(?:C|c)$|^--(?:git-dir|work-tree|namespace|super-prefix|config-env)$/;

// A git command's subcommand and what follows it, past global options.
export function gitArgs(argv: string[]): string[] {
  const args = argv.slice(1);
  let i = 0;
  while (i < args.length && args[i]!.startsWith("-")) i += GIT_VAL_OPT.test(args[i]!) ? 2 : 1;
  return args.slice(i);
}

// The command xargs runs, past its own options; echo when none is named.
function xargsProgram(argv: string[]): string[] {
  const args = argv.slice(1);
  let i = 0;
  // xargs running xargs runs what the last one names.
  while (args[i]?.startsWith("-") || path.basename(args[i] ?? "") === "xargs")
    i += XARGS_VALUES.has(args[i]!) ? 2 : 1;
  const inner = args.slice(i).map((word, j) => (j === 0 ? path.basename(word) : word));
  return inner.length ? inner : ["echo"];
}

// Programs that read unless one of their arguments matches.
const WRITE_ARGS: Record<string, RegExp> = {
  // In place, or sed's own `w file` command.
  sed: /^(?:-[a-zA-Z]*i|--in-place)|(?:^|[;{}\n$\d]|\/[gpiIMme\d]*)\s*[wW] +\S/,
  // -p and -o name a format (-pini).
  yq: /^(?:-[^-=opfs]*i|--in-?place)/,
  sort: /^(?:-[a-zA-Z]*o|--o)/,
  tree: /^-[a-zA-Z]*o/,
  find: /^-(?:delete|exec|execdir|ok|fprint|fls)/,
  dd: /^of=/,
};
// Programs whose second operand is the file they write, with the options of
// each that take a value.
const WRITES_SECOND: Record<string, Set<string>> = {
  xxd: new Set(["-c", "-g", "-l", "-o", "-s", "-n", "-R", "-cols", "-len", "-seek"]),
  uniq: new Set(["-f", "-s", "-w"]),
};

// A command's operands, past its options and their values.
function operandsOf(args: string[], values: Set<string>): string[] {
  return args.filter(
    (arg, i) => (arg === "-" || !arg.startsWith("-")) && !values.has(args[i - 1] ?? ""),
  );
}

function readOnly(argv: string[], segment: string): boolean {
  if (writesRedirect(segment)) return false;
  const [name] = argv;
  if (name === undefined) return true;
  if (name === "git")
    return (
      GIT_READ_ONLY.has(gitArgs(argv)[0] ?? "status") &&
      !argv.some((arg) => /^--output(?:=|$)/.test(arg))
    );
  if (name === "xargs") return readOnly(xargsProgram(argv), "");
  if (Object.hasOwn(WRITE_ARGS, name)) return !argv.slice(1).some((a) => WRITE_ARGS[name]!.test(a));
  if (Object.hasOwn(WRITES_SECOND, name)) {
    // `2>/dev/null` is no operand.
    const bare = segment.replace(/\d*>>?\s*\/dev\/null\b|\d*>&\d+/g, " ");
    const args = (segment ? program(bare) : argv).slice(1);
    return operandsOf(args, WRITES_SECOND[name]!).length < 2;
  }
  return READ_ONLY.has(name);
}

// The safer way to each refused git change, by subcommand. Rewrites with no
// safe form (filter-branch, reflog expire) have none.
const GIT_REMEDIES: Record<string, string> = {
  reset:
    "To set work aside, use `git stash`; to move the branch and keep the changes, " +
    "use `git reset --soft` or `git reset --mixed`.",
  clean: "`git clean -n` lists what it would delete; remove the files you mean by name.",
  push: "Push without force; if the remote moved, fetch and rebase onto it first.",
  branch: "`git branch -d` deletes a branch once it is merged.",
  stash: "Leave the stash in place; `git stash list` shows it, `git stash pop` applies it.",
  "update-ref": "Leave the ref in place; `git branch -d` removes a merged branch.",
  gc: "`git gc` without --prune keeps unreachable objects recoverable.",
};

function historyFinding(argv: string[]): ProtectedFinding | undefined {
  if (!destroysHistory(argv)) return undefined;
  const remedy = GIT_REMEDIES[gitArgs(argv)[0] ?? ""];
  return remedy ? { kind: "git", remedy } : { kind: "git" };
}

// The short options each of these may share a word with -n, its dry run.
const DRY_RUN: Record<string, RegExp> = {
  clean: /^-[dfiqxX]*n[dfiqxXn]*$/,
  push: /^-[fqudv]*n[fqudvn]*$/,
  reflog: /^-n$/,
};
// Their options that take the next word, alone or last in a cluster.
const TAKES_WORD = /^-[a-zA-Z]*[eo]$|^--(?:e|pu|rec|rep)[\w-]*$/;

// A dry run changes nothing. Only where git reads it as one: not as another
// option's value, past `--`, or taken back.
function dryRun(sub: string | undefined, rest: string[]): boolean {
  if (sub === undefined || !Object.hasOwn(DRY_RUN, sub)) return false;
  const end = rest.indexOf("--");
  const options = end < 0 ? rest : rest.slice(0, end);
  if (options.some((arg) => arg.startsWith("--no-d"))) return false;
  return options.some(
    (arg, i) =>
      (arg === "--dry-run" || DRY_RUN[sub]!.test(arg)) && !TAKES_WORD.test(options[i - 1] ?? ""),
  );
}

// git subcommands that throw away commits, refs or uncommitted work beyond
// what reflog can bring back.
function destroysHistory(argv: string[]): boolean {
  if (argv[0] !== "git") return false;
  const [sub, ...rest] = gitArgs(argv);
  // Git takes a long option cut short (`reset --har`).
  const has = (...flags: string[]) =>
    rest.some((arg) => {
      const given = arg.split("=", 1)[0]!;
      return given.length > 2 && flags.some((flag) => flag.startsWith(given));
    });
  const hasShort = (ch: string) => rest.some((arg) => /^-[a-zA-Z]+$/.test(arg) && arg.includes(ch));
  if (dryRun(sub, rest)) return false;
  switch (sub) {
    case "reset":
      return has("--hard");
    case "clean":
      return has("--force") || hasShort("f");
    case "push":
      return (
        has(
          "--force",
          "--force-with-lease",
          "--force-if-includes",
          "--mirror",
          "--delete",
          "--prune",
        ) ||
        hasShort("f") ||
        hasShort("d") ||
        rest.some((arg) => /^[+:]/.test(arg))
      );
    case "branch":
      return (
        hasShort("D") || ((hasShort("d") || has("--delete")) && (hasShort("f") || has("--force")))
      );
    case "filter-branch":
    case "filter-repo":
      return true;
    case "reflog":
      return rest[0] === "expire" || rest[0] === "delete";
    case "update-ref":
      return hasShort("d");
    case "stash":
      return rest[0] === "drop" || rest[0] === "clear";
    case "gc":
      return has("--prune");
    default:
      return false;
  }
}

const REMOVERS = new Set(["rm", "rmdir", "shred", "unlink", "trash", "trash-put", "mv"]);
const FIND_ACTIONS = new Set(["-exec", "-execdir", "-ok", "-okdir"]);
const XARGS_VALUES = new Set(["-I", "-n", "-P", "-d", "-L", "-s", "-a", "-E", "--arg-file"]);

// Names a find -name glob must not match to narrow a deletion: .git and
// files inside it, the protected files, and what the protected dirs hold.
function protectedNames(roots: ReturnType<typeof protectedRoots>): string[] {
  const names = new Set([".git", "HEAD", "config", "index", "packed-refs", "main", "a.pack"]);
  for (const file of roots.files) names.add(path.basename(file));
  for (const dir of roots.dirs) {
    names.add(path.basename(dir));
    try {
      for (const name of readdirSync(dir)) names.add(name);
    } catch {
      continue;
    }
  }
  return [...names];
}

// The commands find runs: `find . -exec curl -F f=@{} … \;` sends.
function findPrograms(argv: string[]): Command[] {
  return argv.flatMap((arg, i) => {
    if (!FIND_ACTIONS.has(arg)) return [];
    const rest = argv.slice(i + 1);
    const end = rest.findIndex((word) => /^[;+]$/.test(word));
    const inner = end < 0 ? rest : rest.slice(0, end);
    if (inner.length === 0) return [];
    return [{ segment: inner.join(" "), argv: [path.basename(inner[0]!), ...inner.slice(1)] }];
  });
}

// find deletes, or runs something that may change what it finds.
function findChanges(argv: string[]): boolean {
  return argv.some(
    (arg, i) =>
      arg === "-delete" ||
      (FIND_ACTIONS.has(arg) && !READ_ONLY.has(path.basename(argv[i + 1] ?? ""))),
  );
}

// find's start points, or none when a -name glob keeps it off everything
// protected. A negated or or-ed glob narrows nothing.
function findTargets(argv: string[], roots: ReturnType<typeof protectedRoots>): string[] {
  const args = argv.slice(1);
  while (/^-(?:[HLP]|O\d)$/.test(args[0] ?? "")) args.shift();
  const end = args.findIndex((arg) => /^[-(!]/.test(arg));
  const starts = end < 0 ? args : args.slice(0, end);
  const globs = argv.flatMap((arg, i) =>
    /^-i?name$/.test(arg) && argv[i + 1] && !["!", "-not"].includes(argv[i - 1] ?? "")
      ? [new RegExp(globRegExp(argv[i + 1]!).source, arg === "-iname" ? "i" : "")]
      : [],
  );
  const alternatives = argv.includes("-o") || argv.includes("-or");
  const names = protectedNames(roots);
  if (!alternatives && globs.some((glob) => !names.some((name) => glob.test(name)))) return [];
  return starts.length > 0 ? starts : ["."];
}

// What a segment removes or rewrites wholesale: a remover's operands, a
// changing find's start points, an rsync --delete destination, and a
// remover run by xargs over a find's output (`previous`).
function removedPaths(
  argv: string[],
  previous: string[],
  roots: ReturnType<typeof protectedRoots>,
): string[] {
  const [name = "", ...args] = argv;
  const operands = (list: string[]) => list.filter((arg) => !arg.startsWith("-"));
  // mv's last argument is where things go, not what goes.
  if (REMOVERS.has(name)) return operands(name === "mv" ? args.slice(0, -1) : args);
  if (name === "find") return findChanges(argv) ? findTargets(argv, roots) : [];
  if (name === "rsync") {
    const paths = operands(args);
    return [
      ...(args.some((arg) => arg.startsWith("--delete")) ? paths.slice(-1) : []),
      ...(args.includes("--remove-source-files") ? paths.slice(0, -1) : []),
    ];
  }
  if (name !== "xargs") return [];
  const inner = xargsProgram(argv);
  if (!REMOVERS.has(inner[0] ?? "")) return [];
  const piped = previous[0] === "find" ? findTargets(previous, roots) : [];
  return [...removedPaths(inner, [], roots), ...piped];
}

// Directories the command moves into, so a relative name after `cd dir &&`
// or `git -C dir` resolves where it will run.
// A `cd` counts from where the last one went, from before that one (it may have
// run in a subshell) and from the start: `cd ~/.config && cd ithildin` was read
// from the start alone, and removed a protected file.
function commandDirs(commands: Command[], cwd: string): Set<string> {
  const dirs = new Set([cwd]);
  let [at, before] = [cwd, cwd];
  for (const { argv } of commands) {
    const [name, ...args] = argv;
    const moves = name === "cd" || name === "pushd";
    if (!moves && name !== "git") continue;
    const targets = moves
      ? [args.find((arg) => !arg.startsWith("-")) ?? (name === "cd" ? "~" : "")]
      : gitDirs(args);
    if (moves && args.includes("-")) {
      [at, before] = [before, at];
      continue;
    }
    const here = at;
    for (const from of new Set([cwd, before, here])) {
      let dir = from;
      for (const target of targets) {
        dir = path.resolve(dir, expandHome(target));
        dirs.add(dir);
      }
      if (moves && from === here) at = dir;
    }
    if (moves) before = here;
  }
  return dirs;
}

// The folders of git's -C options, each counted from the one before.
function gitDirs(args: string[]): string[] {
  const dirs: string[] = [];
  for (let i = 0; args[i]?.startsWith("-"); i += GIT_VAL_OPT.test(args[i]!) ? 2 : 1)
    if (args[i] === "-C" && args[i + 1]) dirs.push(args[i + 1]!);
  return dirs;
}

// Options of cp, install, ln and mv that take the next word.
const COPY_VALUES = new Set(
  "-S -m -o -g --suffix --mode --owner --group --target-directory".split(" "),
);

// Where cp, install, ln and mv put things: the destination, and each name in it
// (`cp /tmp/.mcp.json .`). Undefined when the command is none of them.
function copyTargets(argv: string[]): string[] | undefined {
  const [name = "", ...args] = argv;
  if (!["cp", "install", "ln", "mv"].includes(name)) return undefined;
  const into = args.flatMap((arg, i) => {
    const named = /^(?:-[^-Smogt]*t|--target-directory=?)(.*)$/s.exec(arg);
    return named ? [named[1] || (args[i + 1] ?? "")] : [];
  });
  const operands = operandsOf(args, COPY_VALUES).filter((arg) => !into.includes(arg));
  // `ln -s /tmp/.mcp.json` makes the link here.
  if (name === "ln" && operands.length === 1) operands.push(".");
  const to = into[0] ?? operands.pop();
  return to ? [to, ...operands.map((from) => path.join(to, path.basename(from)))] : [];
}

// The text of a command that may name what it writes. cp and install only read
// their sources (unless they link them), and --exclude names what is left alone.
function writtenText(argv: string[], segment: string): string {
  const copies =
    (argv[0] === "cp" || argv[0] === "install") &&
    !writesRedirect(segment) &&
    !argv.some((arg) => /^(?:-[a-zA-Z]*[lsdD]|--(?:l|sy|d))/.test(arg));
  if (copies) return "";
  return segment.replace(/(^|\s)--exclude\s+(?:'[^']*'|"[^"]*"|[^\s<>"']+)(?=\s|$)/g, "$1");
}

// File names written against an option that says where output goes
// (`--output=x`, `-ox`), or inside a sed script (`w x`).
function gluedNames(argv: string[]): string[] {
  return argv.slice(1).flatMap((arg) => {
    const named =
      /^--(?:o|out[\w-]*|dest[\w-]*|directory)=(.+)$/s.exec(arg) ??
      /^-[a-zA-Z]*?[oPCd](.+)$/s.exec(arg);
    const scripted =
      argv[0] === "sed" ? [...arg.matchAll(/[wW](?= +(\S+))/g)].map((match) => match[1]!) : [];
    return [...(named ? [named[1]!] : []), ...scripted];
  });
}

// Words that name other files in another folder.
const DEPENDS_ON_FOLDER = /[*?[]|\$'/;

function withRemedy(kind: ProtectedKind, removing: boolean): ProtectedFinding {
  if (kind === "config") return { kind, remedy: CONFIG_REMEDY };
  return removing ? { kind, remedy: REMOVE_REMEDY } : { kind };
}

function bashChange(
  raw: string,
  cwd: string,
  roots: ReturnType<typeof protectedRoots>,
): ProtectedFinding | undefined {
  const commands = commandsIn(raw);
  const dirs = commandDirs(commands, cwd);
  let previous: string[] = [];
  // Each path is looked up on disk once: a long line names the same few over and
  // over, in every folder (100 KB of `$(a ` took 13 s).
  const known = new Map<string, ProtectedKind | undefined>();
  const folders = new Map<string, string | undefined>();
  const folder = (dir: string) => {
    if (!folders.has(dir)) folders.set(dir, real(dir));
    return folders.get(dir);
  };
  const kindOf = (candidate: string, dir: string) => {
    const key = path.resolve(dir, expandHome(candidate.replace(/^@/, "")));
    if (!known.has(key)) known.set(key, protectedPath(candidate, dir, roots, folder));
    return known.get(key);
  };
  // The names in a text, read once unless they depend on the folder.
  const namesIn = (texts: string[]) => {
    const names = (list: string[], dir: string) =>
      new Set(list.flatMap((text) => commandPathCandidates(text, dir)).filter(Boolean));
    const fixed = names(
      texts.filter((text) => !DEPENDS_ON_FOLDER.test(text)),
      cwd,
    );
    const rest = texts.filter((text) => DEPENDS_ON_FOLDER.test(text));
    return (dir: string) => (rest.length ? [...fixed, ...names(rest, dir)] : fixed);
  };
  const seen = new Set<string>();
  for (const { segment, argv } of commands) {
    const upstream = previous;
    previous = argv;
    const history = historyFinding(argv);
    if (history) return history;
    if (readOnly(argv, segment) || onlyPrints(argv, raw)) continue;
    // A sourced script is read; what it runs is not known here.
    if ((argv[0] === "source" || argv[0] === ".") && !writesRedirect(segment)) continue;
    const removed = removedPaths(argv, upstream, roots);
    // The same command again, in the same folders, finds the same.
    const key = JSON.stringify([segment, removed]);
    if (seen.has(key)) continue;
    seen.add(key);
    const written = namesIn([
      writtenText(argv, segment),
      ...(copyTargets(argv) ?? []),
      ...gluedNames(argv),
    ]);
    const gone = namesIn(removed);
    for (const dir of dirs) {
      for (const candidate of written(dir)) {
        const kind = kindOf(candidate, dir);
        if (kind) return withRemedy(kind, removed.length > 0);
      }
      for (const candidate of gone(dir)) {
        const kind = holdsProtected(candidate, dir, roots, folder);
        if (kind) return withRemedy(kind, true);
      }
    }
  }
  return undefined;
}

// Each simple command in a command line, as its program and arguments.
export function shellPrograms(command: string): string[][] {
  return commandsIn(command).map(({ argv }) => argv);
}

// A shell call that may write something: a segment that is not a read.
export function shellWrites(args: unknown): boolean {
  const command = shellCommand(args);
  if (command === undefined) return false;
  return commandsIn(command).some(({ segment, argv }) => !readOnly(argv, segment));
}

// What a tool call would change that is protected, and the safer way to do
// it, or undefined. Shell and write calls are known by their arguments as
// well as their name (tools.ts).
export function protectedFinding(
  toolName: string,
  args: unknown,
  cwd: string,
): ProtectedFinding | undefined {
  const command = shellCommand(args);
  if (command !== undefined) return bashChange(command, cwd, protectedRoots());
  const targets = writeTargets(toolName, args);
  if (!targets) return;
  const roots = protectedRoots();
  for (const target of targets) {
    const kind = protectedPath(target, cwd, roots);
    if (kind) return withRemedy(kind, false);
  }
  return undefined;
}

export function protectedChange(
  toolName: string,
  args: unknown,
  cwd: string,
): ProtectedKind | undefined {
  return protectedFinding(toolName, args, cwd)?.kind;
}
