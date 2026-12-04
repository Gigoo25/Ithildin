// Swap-back: tool calls name stand-ins, tools need real values.
//
// The model only ever sees stand-ins. When it calls a tool with one, the proxy
// replaces the stand-in with the real value in the call's arguments, in the
// reply on its way to the agent (proxy/src/streams.ts). The agent runs the
// tool with the real value and keeps it in its transcript. The tool's output
// is scanned on the way back as usual, and every value swapped in here is
// added to that scan, so the next request carries the stand-in again.
//
// Egress: a real value must not leave the machine for somewhere that is not
// your own infrastructure. The web tools never get swapped values. In Bash,
// a command that talks to the network may carry a stand-in only as the
// destination it connects to (your host); a stand-in anywhere else in such
// a command (a query string, a request body, a pipe into curl) is egress,
// and the caller blocks the call.
// This is a lexical check: a script written to disk and run later is out of
// its reach.

import type { AliasBook, Resolved } from "./aliases.ts";
import { reportActivity } from "./activity.ts";
import { assert } from "./assert.ts";
import { blank, heredocBodies, maskQuotes } from "./shell-data.ts";
import { gaps, topLevelParts, type Range } from "./shell-lists.ts";

export interface Swap {
  // Arguments with every stand-in replaced (same shape as the input).
  input: unknown;
  resolved: Resolved[];
  // Stand-ins that could not be resolved (another key, or never seen).
  unresolved: string[];
  // Stand-ins in positions that would send the real value off the machine.
  egress: string[];
}

const WEB_TOOLS = new Set(["web_fetch", "web_search"]);

// Programs that send data over the network, and those among them whose bare
// positional argument is a destination host.
const NETWORK_CLIENTS = new Set([
  "curl",
  "wget",
  "http",
  "https",
  "xh",
  "httpie",
  "aria2c",
  "nc",
  "ncat",
  "netcat",
  "socat",
  "telnet",
  "ftp",
  "lftp",
  "ssh",
  "scp",
  "sftp",
  "rsync",
  "mosh",
  "git",
]);
const GIT_NETWORK = new Set(["push", "fetch", "pull", "clone", "ls-remote"]);
// Global options whose value is the next word (git -C dir push).
const GIT_OPTION_VALUES = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace"]);

// Whether git's subcommand talks to a remote. Only the subcommand counts: a
// network word anywhere after git withheld `git stash push` and
// `git log --grep push`, local commands that name a home path.
function gitReachesRemote(args: string[]): boolean {
  for (let j = 0; j < args.length; j++) {
    const arg = args[j]!;
    if (GIT_OPTION_VALUES.has(arg)) {
      j++;
      continue;
    }
    if (arg.startsWith("-")) continue;
    if (GIT_NETWORK.has(arg)) return true;
    // git submodule update and git remote update fetch.
    return (arg === "submodule" || arg === "remote") && args.slice(j + 1).includes("update");
  }
  return false;
}
const HOST_ARG_CLIENTS = new Set([
  "nc",
  "ncat",
  "netcat",
  "telnet",
  "ssh",
  "sftp",
  "mosh",
  "ftp",
  "lftp",
]);
// ssh-style options that take a value.
const OPTION_VALUES = new Set([
  "-p",
  "-P",
  "-i",
  "-l",
  "-o",
  "-F",
  "-J",
  "-L",
  "-R",
  "-D",
  "-b",
  "-c",
  "-E",
  "-e",
  "-m",
  "-O",
  "-Q",
  "-S",
  "-W",
  "-w",
  "-B",
]);

type Span = { text: string; start: number; end: number };

// Stand-ins look like real values, so the book finds them by what it
// minted: whole words only (a stand-in glued into a longer word is something
// else), longest first, and names composed from known parts. Exact stand-ins
// keep the value's case: a mixed-case hostname resolved piece by piece came
// back lowercased, and a case-sensitive lookup (a flake attribute) failed.
function standInSpans(text: string, book: AliasBook): Span[] {
  const found = book.matches(text);
  found.sort((left, right) => left.start - right.start || right.end - left.end);
  const spans: Span[] = [];
  for (const span of found)
    if (!spans.length || span.start >= spans[spans.length - 1]!.end) spans.push(span);
  return spans;
}

// Programs that run the command after them, and their options.
const LAUNCHERS = new Set([
  "sudo",
  "doas",
  "env",
  "command",
  "exec",
  "time",
  "nice",
  "nohup",
  "timeout",
  "xargs",
  "stdbuf",
  "ionice",
  "chrt",
  "taskset",
  "setsid",
  "unbuffer",
  "watch",
  "flock",
  "parallel",
  "{",
  "!",
  // Shell keywords before a command: `do curl …` in a loop was read as local.
  "do",
  "then",
  "else",
  "elif",
  "if",
  "while",
  "until",
]);

function clientName(word: string): string {
  return (
    word
      .replace(/^[$"'`(]+/, "")
      .split("/")
      .pop() ?? ""
  );
}

// Shells that run a nested script passed via -c/-lc.
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "fish"]);

// Where a network client sits in a segment's words: the program, the one a
// launcher runs past its options (timeout 5 wget, sudo -u me curl), or the
// first word of a nested script (bash -c "curl …", $(curl …)).
function clientIndex(words: string[]): number | undefined {
  let launched = true;
  let option = false;
  const inShell = words.some((word) => SHELLS.has(clientName(word)));
  for (const [j, word] of words.entries()) {
    const name = clientName(word);
    if (NETWORK_CLIENTS.has(name) && (launched || /^(?:["'`(]|\$\()/.test(word))) return j;
    if (LAUNCHERS.has(name) || /^[A-Za-z_]\w*=/.test(word) || (inShell && /[;|&]$/.test(word)))
      launched = true;
    else if (launched && (word.startsWith("-") || option || /^\d/.test(word))) {
      option = word.startsWith("-");
      continue;
    } else launched = false;
    option = false;
  }
  return undefined;
}

// Character ranges of network destinations in a Bash command: URL hosts,
// user@host / host:path arguments, and the host argument of ssh-like and
// nc-like clients. Undefined when the command does not talk to the network.
function destinations(command: string): Array<{ start: number; end: number }> | undefined {
  const masked = maskQuotes(command);
  const segments = [...masked.matchAll(/[^|;&\n]+/g)];
  let network = false;
  const ranges: Array<{ start: number; end: number }> = [];
  for (const segment of segments) {
    const text = command.slice(segment.index, segment.index + segment[0].length);
    const words = [...text.matchAll(/\S+/g)].map((word) => ({
      text: word[0],
      start: segment.index + word.index,
    }));
    const i = clientIndex(words.map((word) => word.text));
    if (i === undefined) continue;
    const program = clientName(words[i]!.text);
    if (program === "git" && !gitReachesRemote(words.slice(i + 1).map((word) => word.text)))
      continue;
    network = true;
    for (const url of text.matchAll(
      /[a-z][a-z0-9+.-]*:\/\/(?:[^@\s/]*@)?(\[[^\]\s]+\]|[^/:\s?#'"]+)/gi,
    )) {
      const host = url[1] ?? "";
      const start = segment.index + url.index + url[0].length - host.length;
      ranges.push({ start, end: start + host.length });
    }
    let hostTaken = false;
    for (let j = i + 1; j < words.length; j++) {
      const word = words[j]!;
      if (OPTION_VALUES.has(word.text)) {
        j++;
        continue;
      }
      if (word.text.startsWith("-") || word.text.includes("://")) continue;
      // user@host, host:path (scp, rsync, git), or a bare host argument.
      const target = /^(?:[^@\s]+@)?([^:\s/@]+)(?::|$)/.exec(word.text);
      if (!target) continue;
      const scpLike = word.text.includes(":") || word.text.includes("@");
      if (scpLike || (HOST_ARG_CLIENTS.has(program) && !hostTaken)) {
        const host = target[1] ?? "";
        const start = word.start + word.text.indexOf(host, word.text.indexOf("@") + 1);
        ranges.push({ start, end: start + host.length });
        hostTaken = true;
      }
    }
  }
  return network ? ranges : undefined;
}

// Whether a command runs a network client (git only when it talks to a remote).
export function reachesNetwork(command: string): boolean {
  return destinations(command) !== undefined;
}

function swapString(
  text: string,
  book: AliasBook,
  out: Swap,
  egress: (span: Span) => boolean,
  tool: string,
): string {
  let result = "";
  let last = 0;
  for (const span of standInSpans(text, book)) {
    // Overlapping spans would copy text twice around the swapped value.
    assert(last <= span.start && span.end <= text.length, "stand-in spans ordered, in text");
    const resolved = book.resolve(span.text);
    if (!resolved) {
      out.unresolved.push(span.text);
      continue;
    }
    if (egress(span)) {
      out.egress.push(span.text);
      continue;
    }
    out.resolved.push(resolved);
    reportActivity({ type: "swapped", ...resolved, standIn: span.text, tool });
    result += text.slice(last, span.start) + resolved.value;
    last = span.end;
  }
  return result + text.slice(last);
}

// `list`/`index`: a string inside an array is visited with the array's key
// and its place in it, so an argv command is checked as one command line.
function walk(
  value: unknown,
  visit: (text: string, key: string | undefined, list?: unknown[], index?: number) => string,
  key?: string,
): unknown {
  if (typeof value === "string") return visit(value, key);
  // The redactor masks long integers as digit stand-ins (redactNumber), so
  // the model writes them back as numbers too.
  if (typeof value === "number" && Number.isSafeInteger(value) && Math.abs(value) >= 1e6) {
    const text = String(value);
    const swapped = visit(text, key);
    if (swapped === text) return value;
    return /^-?[1-9]\d*$/.test(swapped) && Number.isSafeInteger(Number(swapped))
      ? Number(swapped)
      : swapped;
  }
  if (Array.isArray(value))
    return value.map((item, index) =>
      typeof item === "string" ? visit(item, key, value, index) : walk(item, visit),
    );
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([childKey, item]) => [
        visit(childKey, undefined),
        walk(item, visit, childKey),
      ]),
    );
  }
  return value;
}

// A part that sets a variable a network part may send (X=v; curl -d "$X").
const SETTERS = "export|declare|local|readonly|typeset|read|mapfile|readarray|for|select|let|alias";
const SETS_VARIABLE = new RegExp(
  `[\\s(!{](?:[A-Za-z_]\\w*(?:\\[[^\\]]*\\])?\\+?=|(?:${SETTERS})(?=\\s|$)|printf\\s+-v)`,
);
// Unquoted, a heredoc body runs $(…) and backticks: it is code, not data.
const RUNS_CODE = /\$\(|`/;

function cutOut(text: string, ranges: Range[]): string {
  const blanked = blank(text, ranges);
  const chars = blanked.split("");
  for (const [from, to] of ranges) if (to > from) chars[from] = ";";
  return chars.join("");
}

const inside = (span: Span, ranges: Range[]) =>
  ranges.some(([from, to]) => span.start >= from && span.end <= to);

// Where in a bash command a stand-in would go out: the top-level parts that
// reach the network, every part that sets variables when one does, and the
// heredoc bodies those parts send. Heredoc bodies are blanked before any
// part is read, so a script that mentions curl is not taken for a curl.
// Undefined when the command does not split (see shell-lists.ts).
function networkRegions(text: string): Range[] | undefined {
  const bodies = heredocBodies(text);
  if (bodies.some(({ body, quoted }) => !quoted && RUNS_CODE.test(text.slice(...body))))
    return undefined;
  const blanked = blank(
    text,
    bodies.map(({ body }) => body),
  );
  const parts = topLevelParts(maskQuotes(blanked));
  if (!parts) return undefined;
  const reaching = parts.filter(
    ([from, to]) => destinations(blanked.slice(from, to)) !== undefined,
  );
  if (reaching.length === 0) return [];
  const regions = parts.filter(
    (part) => reaching.includes(part) || SETS_VARIABLE.test(` ${blanked.slice(...part)}`),
  );
  for (const { op, body } of bodies)
    if (inside({ text: "", start: op, end: op }, reaching)) regions.push(body);
  return regions;
}

// The spans of a command line that would leave the machine, or none when
// the command does not talk to the network. `split`: a bash command, read
// part by part (a codemode script is read whole).
function commandEgress(text: string, book: AliasBook, split = true): (span: Span) => boolean {
  const regions = split ? networkRegions(text) : undefined;
  if (regions?.length === 0) return () => false;
  // Outside the network regions the text is blanked, so destinations and
  // the ownership check below see only what goes out.
  // A blanked gap becomes ";": blank, `done; curl` read as `done curl`, and
  // curl was no longer a command.
  const view = regions ? cutOut(text, gaps(regions, text.length)) : text;
  const ranges = destinations(view);
  // Every destination a stand-in: the data goes to your own hosts, so
  // stand-ins may appear anywhere (ssh host-… "cat /home/user-…/x").
  const spans = ranges ? standInSpans(view, book) : [];
  const external =
    ranges !== undefined &&
    (ranges.length === 0 ||
      ranges.some(
        (range) => !spans.some((span) => span.start <= range.start && span.end >= range.end),
      ));
  if (!external) return () => false;
  return (span) =>
    (!regions || inside(span, regions)) &&
    !ranges!.some((range) => span.start >= range.start && span.end <= range.end);
}

// One word of an argv command (Codex: ["curl", "-d", …] or ["bash", "-lc",
// script]): egress in the argv read as one command line, or in the word read
// as a command line of its own (a shell's script).
function argvEgress(list: unknown[], index: number, book: AliasBook): (span: Span) => boolean {
  const words = list.map((word) => (typeof word === "string" ? word : ""));
  const offset = words.slice(0, index).reduce((sum, word) => sum + word.length + 1, 0);
  const whole = commandEgress(words.join(" "), book);
  const own = commandEgress(words[index]!, book);
  return (span) =>
    own(span) || whole({ ...span, start: span.start + offset, end: span.end + offset });
}

const COMMAND_KEYS = new Set(["command", "cmd", "script"]);

// Pi's codemode: a script (`code`) that calls the agent's tools. Treated as
// web_fetch before, so a home path in it stayed a stand-in and every file call
// failed on a directory that does not exist. Real values may reach the tools
// that stay on this machine; a call to any other (web_fetch, an MCP server's),
// `models` (classifiers and image models may be remote), or a tool picked by a
// computed name makes every stand-in in the script egress. Shell commands in
// it get bash's destination check.
export const CODE_TOOL = "codemode";
const SCRIPT_LOCAL_TOOLS = new Set([
  "bash",
  "read",
  "edit",
  "write",
  "grep",
  "find",
  "ls",
  "ask",
  "ithildin_retrieve",
]);

// Direct JS network APIs or global aliasing that bypass `tools.*`.
const SCRIPT_NETWORK = new RegExp(
  String.raw`(?<![.\w])fetch\s*\(|\b(?:globalThis|window|self)\s*[.[]|` +
    String.raw`\b(?:XMLHttpRequest|WebSocket|EventSource)\b|` +
    String.raw`\bnode:(?:https?|net|tls|dgram|dns)\b`,
);

function scriptEgress(text: string, book: AliasBook): (span: Span) => boolean {
  // Every `tools` reference must be a direct call to an allowed local tool;
  // destructuring (`const { web_fetch } = tools`), aliasing (`const t = tools`),
  // computed indexing (`tools[name]`), `models`, or direct `fetch(` count as egress.
  const refs = [...text.matchAll(/\btools\b(?:\s*(?:\.\s*(\w+)|\[\s*(["'`])(\w+)\2\s*\]))?/g)];
  const remote =
    /\bmodels\b/.test(text) ||
    SCRIPT_NETWORK.test(text) ||
    refs.some((call) => !SCRIPT_LOCAL_TOOLS.has(call[1] ?? call[3] ?? ""));
  return remote ? () => true : commandEgress(text, book, false);
}

// `offMachineAllowed`: [allow-pii] lets real values go anywhere.
export function planSwapBack(
  toolName: string,
  input: unknown,
  book: AliasBook,
  offMachineAllowed: boolean,
): Swap {
  const out: Swap = { input, resolved: [], unresolved: [], egress: [] };
  // A shell call with its script under some other key: any string may run.
  const keyed =
    !!input && typeof input === "object" && Object.keys(input).some((k) => COMMAND_KEYS.has(k));
  out.input = walk(input, (text, key, list, index) => {
    let egress: (span: Span) => boolean = () => false;
    if (!offMachineAllowed) {
      if (WEB_TOOLS.has(toolName)) egress = () => true;
      else if (toolName === CODE_TOOL) egress = scriptEgress(text, book);
      else if (toolName === "bash" && (!keyed || (key !== undefined && COMMAND_KEYS.has(key))))
        egress = list ? argvEgress(list, index!, book) : commandEgress(text, book);
    }
    return swapString(text, book, out, egress, toolName);
  });
  return out;
}
