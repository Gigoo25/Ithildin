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
import { blank, heredocBodies } from "./shell-data.ts";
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
// A clone from one folder to another here sends nothing, yet was withheld for
// naming a home path. Only bare paths and these options pass: a setting (-c), a
// submodule, a variable or $(…) could still reach a remote, and a colon or an @
// could name a host.
const LOCAL_PATH = String.raw`(?:~|\.{1,2})?/[\w./+~-]*`;
const LOCAL_CLONE = new RegExp(
  String.raw`^(?:\s+-C\s+${LOCAL_PATH})?\s+clone` +
    String.raw`(?:\s+(?:-[qlsn]|--(?:quiet|local|no-hardlinks|shared|no-checkout|bare|mirror)))*` +
    String.raw`\s+${LOCAL_PATH}(?:\s+${LOCAL_PATH})?(?:\s+2>)?\s*$`,
);
// An rsync between two folders here, by the same rule: no colon, no variable,
// and no -e or --rsh, which name a program to reach a host with.
const LOCAL_RSYNC = new RegExp(
  String.raw`^(?:\s+(?:-[a-df-zA-Z]+|--(?!rsh|rsync-path)[\w-]+(?:=[\w./+~*?'"-]*)?|` +
    String.raw`[\w./+~*?'"][\w./+~*?'"-]*))+(?:\s+2>)?\s*$`,
);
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
  // find's: `find . -exec curl -d … \;`.
  "-exec",
  "-execdir",
  "-ok",
  "-okdir",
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

interface ClientCall {
  program: string;
  // The segment the client runs in, its words, and the client's place in them.
  text: string;
  start: number;
  words: Array<{ text: string; start: number }>;
  at: number;
}

const underscores = (text: string) => "_".repeat(text.length);

// Quoted values of assignments filled in: in `X='a b' curl …` the word `b'`
// stood before curl, which then was not read as a command. One that runs a
// command itself stays.
function maskAssigned(text: string): string {
  return text.replace(
    /(\b[A-Za-z_]\w*=)('[^']*'|"(?:[^"\\]|\\.)*")/g,
    (whole, name: string, value: string) =>
      /\$\(|`/.test(value) ? whole : name + underscores(value),
  );
}

// Past this many levels of nesting the rest of the text counts as quoted.
const NESTING_MAX = 50;

// Where the quote, $(…) or `…` opening at `at` ends. Read by nesting, not by a
// pattern: in "$(echo '{"a":"b"}')" a pattern ended the string at `{"`, and the
// value after it was read as an address. A quote nothing closes is a plain
// character (undefined); a parenthesis nothing closes runs to the end.
function quoteEnd(
  text: string,
  at: number,
  seen: Map<number, number | undefined>,
  depth = 0,
): number | undefined {
  if (seen.has(at)) return seen.get(at);
  if (depth > NESTING_MAX) return text.length;
  const open = text[at]!;
  const escaped = open === "\\" ? /^\\+["']/.exec(text.slice(at, at + 16))?.[0] : undefined;
  let end: number | undefined;
  if (escaped || open === "'" || open === "`") {
    const close = escaped ?? open;
    const found = text.indexOf(close, at + close.length);
    end = found < 0 ? undefined : found + close.length;
  } else if (open === '"' || open === "(") {
    const close = open === "(" ? ")" : '"';
    let i = at + 1;
    while (i < text.length && text[i] !== close) {
      if (text[i] === "\\") i += 2;
      else {
        const nests =
          open === "(" ? /["'`(]/.test(text[i]!) : /^(?:`|\$\()/.test(text.slice(i, i + 2));
        const from = text[i] === "$" ? i + 1 : i;
        i = (nests ? quoteEnd(text, from, seen, depth + 1) : undefined) ?? i + 1;
      }
    }
    end = i < text.length ? i + 1 : open === "(" ? text.length : undefined;
  }
  seen.set(at, end);
  return end;
}

// Quoted text filled in, the quotes kept; `whole` fills $(…), <(…) and `…` too,
// so each is part of one word.
function maskShell(text: string, whole = false): string {
  const seen = new Map<number, number | undefined>();
  let out = "";
  for (let at = 0; at < text.length;) {
    const char = text[at]!;
    const opens = whole ? /["'`(\\]/.test(char) : /["'\\]/.test(char);
    const end = opens ? quoteEnd(text, at, seen) : undefined;
    if (end === undefined) {
      out += char;
      at++;
    } else {
      out +=
        char === "(" || char === "`"
          ? "_".repeat(end - at)
          : char + "_".repeat(end - at - 2) + text[end - 1]!;
      at = end;
    }
  }
  return out;
}

// Each network client a Bash command runs (git only when it reaches a remote).
function clientCalls(command: string): ClientCall[] {
  const calls: ClientCall[] = [];
  for (const segment of maskShell(command).matchAll(/[^|;&\n]+/g)) {
    const text = command.slice(segment.index, segment.index + segment[0].length);
    const words = [...maskAssigned(text).matchAll(/\S+/g)].map((word) => ({
      text: text.slice(word.index, word.index + word[0].length),
      start: segment.index + word.index,
    }));
    const i = clientIndex(words.map((word) => word.text));
    if (i === undefined) continue;
    const { text: client, start } = words[i]!;
    const program = clientName(client);
    const rest = text.slice(start - segment.index + client.length);
    if (program === "git" && LOCAL_CLONE.test(rest)) continue;
    if (program === "rsync" && LOCAL_RSYNC.test(rest)) continue;
    // Quoted settings are one word: `git -c http.extraHeader='A: b' push`.
    const args = maskShell(rest, true).match(/\S+/g) ?? [];
    if (program === "git" && !gitReachesRemote(args.map((arg) => arg.replace(/["'`)]+$/, ""))))
      continue;
    calls.push({ program, text, start: segment.index, words, at: i });
  }
  return calls;
}

// The scheme is read back from its "://": read forward, each letter of a long
// word started a scheme (100 KB of base64 in a curl took 10 s).
const URL_HOST = /(?<=[a-z][a-z0-9+.-]*):\/\/(?:[^@\s/]*@)?(\[[^\]\s]+\]|[^/:\s?#'"]+)/gi;

// Character ranges of everything in a Bash command that could be a network
// destination: URL hosts, user@host / host:path arguments, and the host
// argument of ssh-like and nc-like clients. Read loosely, since one that is not
// ours makes the command external; connectionHosts says which may hold a real
// value. Undefined when the command does not talk to the network.
function destinations(command: string): Array<{ start: number; end: number }> | undefined {
  const calls = clientCalls(command);
  const ranges: Array<{ start: number; end: number }> = [];
  for (const { program, text, start: from, words, at } of calls) {
    for (const url of text.matchAll(URL_HOST)) {
      const host = url[1] ?? "";
      const start = from + url.index + url[0].length - host.length;
      ranges.push({ start, end: start + host.length });
    }
    let hostTaken = false;
    for (let j = at + 1; j < words.length; j++) {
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
  return calls.length > 0 ? ranges : undefined;
}

// Options of the URL clients that take no value. Any other option is read as
// taking the next word, so data is never read as a host; a flag missing here
// costs a refused call, not a leak.
interface UrlClient {
  flags: string;
  long: Set<string>;
}
const longFlags = (names: string) => new Set(names.split(" ").map((name) => `--${name}`));
const CURL: UrlClient = {
  flags: "#0123456BGIJLMNORSafgijklnpqsv",
  long: longFlags(
    "silent show-error location location-trusted fail fail-with-body fail-early insecure " +
      "verbose include head get compressed globoff http1.0 http1.1 http2 http2-prior-knowledge " +
      "http3 ipv4 ipv6 no-buffer progress-bar no-progress-meter remote-name remote-name-all " +
      "remote-header-name remote-time create-dirs parallel junk-session-cookies anyauth basic " +
      "digest negotiate ntlm tcp-nodelay path-as-is raw netrc netrc-optional ssl ssl-reqd " +
      "tlsv1 tlsv1.0 tlsv1.1 tlsv1.2 tlsv1.3 retry-all-errors retry-connrefused append " +
      "next disable",
  ),
};
const WGET: UrlClient = {
  flags: "46ESFHKLNbcdhkmnpqrvx",
  long: longFlags(
    "quiet verbose no-verbose continue timestamping recursive mirror page-requisites " +
      "convert-links no-parent no-clobber no-check-certificate content-disposition " +
      "server-response spider show-progress inet4-only inet6-only no-proxy no-cookies " +
      "trust-server-names no-directories no-host-directories force-directories",
  ),
};
const HTTPIE: UrlClient = {
  flags: "46FISbcdfhjmqv",
  long: longFlags(
    "json form multipart verbose headers body meta stream download continue quiet follow " +
      "check-status ignore-stdin offline https",
  ),
};
const URL_CLIENTS: Record<string, UrlClient> = {
  curl: CURL,
  wget: WGET,
  aria2c: { flags: "Vchq", long: longFlags("continue quiet") },
  http: HTTPIE,
  https: HTTPIE,
  httpie: HTTPIE,
  xh: HTTPIE,
};
// Options whose value is an address the client connects to.
const CONNECT_OPTIONS = new Set(["--url", "-x", "--proxy", "--preproxy"]);
// Clients every operand of which may name a host. The others connect to their
// first operand, and send or run what follows it.
const MANY_HOSTS = new Set(["curl", "wget", "aria2c", "scp", "rsync"]);

// Whether an option's value is the next word.
function takesNext(option: string, program: string): boolean {
  const client = URL_CLIENTS[program];
  if (!client) return OPTION_VALUES.has(option);
  if (option.startsWith("--")) return !option.includes("=") && !client.long.has(option);
  // In a cluster (-sSo) the first letter that takes a value takes the rest of
  // the word, or the next word when it ends this one.
  const letters = option.slice(1);
  const valued = [...letters].findIndex((letter) => !client.flags.includes(letter));
  return valued >= 0 && valued === letters.length - 1;
}

// A client's operands and the addresses its options connect to. Quotes are read
// from the client on, so 'X-A: value:1' is one word, inside bash -c "…" too.
function operands({ program, text, start, words, at }: ClientCall): ClientCall["words"] {
  const from = words[at]!.start - start + words[at]!.text.length;
  const found: ClientCall["words"] = [];
  let pending: string | undefined;
  let subcommand = program !== "git";
  let redirected = false;
  for (const word of maskShell(text.slice(from), true).matchAll(/\S+/g)) {
    // `<<< value`, `< file`, `2>/dev/null`: what is read or written, not an operand.
    const redirection = /^(?:\d*|&)(?:<<<|<<-?|<>|>>|>\||[<>])&?/.exec(word[0]);
    if (redirection || redirected) {
      redirected = !!redirection && redirection[0] === word[0];
      continue;
    }
    const raw = text.slice(from + word.index, from + word.index + word[0].length);
    const entry = { text: raw, start: start + from + word.index };
    if (/^[;|&]/.test(raw)) break;
    if (pending !== undefined && !raw.startsWith("-")) {
      if (CONNECT_OPTIONS.has(pending)) found.push(entry);
      pending = undefined;
    } else if (raw.startsWith("-")) {
      const valued =
        takesNext(raw, program) || (!subcommand && GIT_OPTION_VALUES.has(raw) && raw !== "-c");
      pending = valued ? raw : undefined;
    } else if (!subcommand) subcommand = true;
    // httpie's method stands before its URL.
    else if (URL_CLIENTS[program] !== HTTPIE || !/^[A-Z]+$/.test(raw)) {
      found.push(entry);
      if (!MANY_HOSTS.has(program)) break;
    }
    // The next command of a script in quotes.
    if (/[;|&]$/.test(raw)) break;
  }
  return found;
}

const HOST_OPERAND = /^["']?(?:[^@\s:/]+@)?([^:\s/@"']+)(?=:|["']?$)/;
const BARE_URL = /^["']?(?:[^@\s/]+@)?([^:\s/@"'?#]+)/;

// The ranges where a real value may stand in a command that reaches somewhere
// else: the host a client connects to. An option's value, a quoted sentence and
// a remote command are data: `curl -H 'X-A: value:1'` read as host:path, and
// the real value went out in the header.
function connectionHosts(command: string): Array<{ start: number; end: number }> {
  return clientCalls(command).flatMap((call) =>
    operands(call).flatMap((word) => {
      // curl example.com: a URL client takes a host with no scheme.
      const bare = HOST_ARG_CLIENTS.has(call.program) || call.program in URL_CLIENTS;
      const match =
        /^["']?[a-z][a-z0-9+.-]*:\/\/(?:[^@\s/]*@)?(\[[^\]\s]+\]|[^/:\s?#'"]+)/i.exec(word.text) ??
        (call.program in URL_CLIENTS ? BARE_URL : HOST_OPERAND).exec(word.text);
      if (!match) return [];
      // A quoted sentence is no address; a space in a URL's path is fine.
      if (/^[^/?#]*\s/.test(word.text.slice(match[0].length))) return [];
      if (!bare && !/[:@]/.test(word.text)) return [];
      const host = match[1]!;
      const start = word.start + match[0].length - host.length;
      return [{ start, end: start + host.length }];
    }),
  );
}

// Options whose value is a file the client writes here, or the folder git works
// in. None of it is sent.
const LOCAL_OPTIONS: Record<string, Set<string>> = {
  curl: new Set(["-o", "--output", "--output-dir"]),
  wget: new Set(["-o", "-O", "-P", "--output-document", "--output-file", "--directory-prefix"]),
  git: new Set(["-C", "--git-dir", "--work-tree"]),
};
// One path and nothing a shell would expand.
const PLAIN_PATH = /^["']?[\w./+~-]+["']?$/;

// The option a word holds and where its value starts in it (-o, -sSox, --output=x).
function optionIn(word: string, program: string): { name: string; at: number } | undefined {
  const equals = word.indexOf("=");
  if (word.startsWith("--") && equals > 0) return { name: word.slice(0, equals), at: equals + 1 };
  const client = URL_CLIENTS[program];
  if (word.startsWith("--") || !client) return { name: word, at: word.length };
  const valued = [...word.slice(1)].findIndex((letter) => !client.flags.includes(letter));
  return valued < 0 ? undefined : { name: `-${word[valued + 1]!}`, at: valued + 2 };
}

// Where a command names a place on this machine: what an option above or a
// redirect writes. `git -C /home/…/repo pull` and `curl -o /home/…/x` were
// refused for naming a home path, though it never leaves.
function localPlaces(command: string): Range[] {
  return clientCalls(command).flatMap(({ program, text, start, words, at }) => {
    const from = words[at]!.start - start + words[at]!.text.length;
    // A push sends what is in the folder, so one that names it here still asks.
    const pushes = program === "git" && /\spush(?=\s|$)/.test(text.slice(from));
    const options =
      !pushes && Object.hasOwn(LOCAL_OPTIONS, program) ? LOCAL_OPTIONS[program] : undefined;
    const found: Range[] = [];
    let named: boolean | undefined;
    let past = false;
    for (const word of maskShell(text.slice(from), true).matchAll(/\S+/g)) {
      const begin = from + word.index;
      const raw = text.slice(begin, begin + word[0].length);
      const place = (skip: number) => {
        if (PLAIN_PATH.test(raw.slice(skip)))
          found.push([start + begin + skip, start + begin + raw.length]);
      };
      const redirect = /^(?:\d*|&)>>?\|?(?![&(>])/.exec(raw);
      if (named !== undefined) {
        if (named) place(0);
        named = undefined;
      } else if (redirect) {
        if (redirect[0] === raw) named = true;
        else place(redirect[0].length);
      } else if (!raw.startsWith("-")) past ||= program === "git";
      else if (!past) {
        const option = optionIn(raw, program);
        const local = !!option && !!options?.has(option.name);
        if (option && option.at < raw.length) {
          if (local) place(option.at);
        } else if (program === "git" ? GIT_OPTION_VALUES.has(raw) : takesNext(raw, program))
          named = local;
      }
    }
    return found;
  });
}

// A command continued on the next line, as one line of the same length. Read
// apart, the second line's data belonged to no client. Heredoc bodies stay.
export function joinLines(text: string): string {
  if (!text.includes("\\\n")) return text;
  const bodies = heredocBodies(text);
  return text.replace(/\\\n/g, (pair, at: number) =>
    bodies.some(({ body: [from, to] }) => at >= from && at < to) ? pair : "  ",
  );
}

// Whether a command runs a network client (git only when it talks to a remote).
export function reachesNetwork(command: string): boolean {
  return destinations(joinLines(command)) !== undefined;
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
  const parts = topLevelParts(maskShell(blanked));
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
function commandEgress(source: string, book: AliasBook, split = true): (span: Span) => boolean {
  const text = joinLines(source);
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
  const hosts = ranges ? connectionHosts(view) : [];
  const external =
    ranges !== undefined &&
    (hosts.length === 0 ||
      [...ranges, ...hosts].some(
        (range) => !spans.some((span) => span.start <= range.start && span.end >= range.end),
      ));
  if (!external) return () => false;
  // A heredoc body is data even where it reads like a command.
  const bodies = heredocBodies(text).map(({ body }) => body);
  const local = split
    ? localPlaces(view).filter(
        ([from, to]) => !bodies.some((body) => from < body[1] && to > body[0]),
      )
    : [];
  return (span) =>
    (!regions || inside(span, regions)) &&
    !inside(span, local) &&
    // The whole host: in `value.example.com` the value goes to example.com.
    !hosts.some((range) => span.start === range.start && span.end === range.end);
}

// One word of an argv command (Codex: ["curl", "-d", …] or ["bash", "-lc",
// script]): egress in the argv read as one command line, or in the word read
// as a command line of its own (a shell's script). Joined, a word holding spaces
// falls apart into words that read as hosts, so it is read with those filled too.
function argvEgress(list: unknown[], index: number, book: AliasBook): (span: Span) => boolean {
  const words = list.map((word) => (typeof word === "string" ? word : ""));
  const offset = words.slice(0, index).reduce((sum, word) => sum + word.length + 1, 0);
  const whole = commandEgress(words.join(" "), book);
  const filled = commandEgress(
    words.map((word) => word.replace(/[\s;|&'"`$()<>]/g, "_")).join(" "),
    book,
  );
  const own = commandEgress(words[index]!, book);
  return (span) => {
    const placed = { ...span, start: span.start + offset, end: span.end + offset };
    return own(span) || whole(placed) || filled(placed);
  };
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
