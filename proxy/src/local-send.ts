// Sends that stay on this machine: curl to localhost, 127.x or [::1].
//
// The send guard took every curl -d for one that leaves, so an agent that had
// read one web page could not test the server it was writing. This takes such
// a call back out, by allowlist: an option, address or quoting it does not know
// keeps the block. So do the ways a local-looking curl still leaves: a redirect
// followed (-L), a proxy, a config file, --resolve, and this proxy's own port,
// which forwards to a provider. What another local service does with the data
// is out of sight.

import { joinLines } from "../engine/lib/swap-back.ts";
import { commandsIn, heredocsAsData, maskQuotes } from "./protect.ts";

// curl's options that change nothing about where it connects.
const FLAGS = "0GINSfgiksv";
const VALUED = "AFHTXdemouw";
const LONG_FLAGS = new Set(
  (
    "silent show-error fail fail-with-body include head get insecure verbose no-buffer " +
    "compressed globoff http1.1 no-progress-meter retry-connrefused"
  )
    .split(" ")
    .map((name) => `--${name}`),
);
const LONG_VALUED = new Set(
  (
    "data data-raw data-binary data-ascii data-urlencode json form form-string upload-file " +
    "header request max-time connect-timeout output write-out user user-agent retry retry-delay"
  )
    .split(" ")
    .map((name) => `--${name}`),
);

const LOCAL_URL =
  /^(?:https?:\/\/)?(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::(\d{1,5}))?(?:[/?].*)?$/i;

let ownPort = 18_733;
export function setOwnPort(port: number): void {
  ownPort = port;
}

function localUrl(word: string): boolean {
  const match = LOCAL_URL.exec(word);
  return match !== null && Number(match[1] ?? 80) !== ownPort;
}

// Whether an option takes the next word; undefined when it is not known.
function takesNext(option: string): boolean | undefined {
  // -d"" is -d to a shell, and takes the next word.
  if (/""|''/.test(option)) return undefined;
  if (option.startsWith("--"))
    return LONG_VALUED.has(option) || (LONG_FLAGS.has(option) ? false : undefined);
  const letters = option.slice(1);
  for (let i = 0; i < letters.length; i++) {
    if (VALUED.includes(letters[i]!)) return i === letters.length - 1;
    if (!FLAGS.includes(letters[i]!)) return undefined;
  }
  return letters === "" ? undefined : false;
}

function localCurl([name, ...args]: string[]): boolean {
  if (name !== "curl" || args.some((arg) => /[$`]/.test(arg))) return false;
  let urls = 0;
  for (let i = 0; i < args.length; i++) {
    if (args[i]!.startsWith("-")) {
      const next = takesNext(args[i]!);
      if (next === undefined) return false;
      if (next) i++;
    } else if (localUrl(args[i]!)) urls++;
    else return false;
  }
  return urls > 0;
}

// Text the word splitter reads differently from a shell (an escaped quote or
// space, a brace or glob expansion), which could pass an address off as data;
// and settings that send a curl elsewhere.
const ESCAPED_QUOTE = /\\["']/;
const EXPANDED = /[\\*]|\{[^\s{}]*(?:,|\.\.)/;
// ? and [ expand too, but stand in a URL's query and in [::1].
const GLOB_WORD = /(?<=\s)(?!https?:|localhost|127\.|\[::1\])[^\s"']*[?[]/i;
const REROUTED = /_proxy\b|\b(?:CURL_HOME|XDG_CONFIG_HOME|HOME)=/i;
const REDIRECTION = /(?:(?<=\s)\d|&)?(?:<<<|<<-?|>>|[<>])\s*(?:&\d|[^\s;|&()<>]+)/g;

// Newlines inside quotes as spaces: the word splitter ends a quote at one.
function onOneLine(command: string): string {
  const masked = maskQuotes(command);
  return command.replace(/\n/g, (newline, at: number) => (masked[at] === "\n" ? newline : " "));
}

// Redirections blanked: a file written or read is not an address.
function withoutRedirections(command: string): string {
  let out = "";
  let last = 0;
  for (const match of maskQuotes(command).matchAll(REDIRECTION)) {
    out += `${command.slice(last, match.index)} `;
    last = match.index + match[0].length;
  }
  return out + command.slice(last);
}

// Whether a command line has a curl to this machine and, `leaves` says, nothing
// else that reaches off it.
export function sendsOnlyLocally(command: string, leaves: (argv: string[]) => boolean): boolean {
  // `\curl` only skips an alias.
  const joined = joinLines(command).replace(/(^|[;&|]\s*)\\(?=[A-Za-z])/g, "$1");
  if (ESCAPED_QUOTE.test(joined) || REROUTED.test(joined)) return false;
  // An unquoted heredoc runs the commands in its body.
  if (joined.includes("<<") && /\$\(|`/.test(joined)) return false;
  const lines = onOneLine(heredocsAsData(joined));
  const masked = maskQuotes(lines);
  if (EXPANDED.test(masked) || GLOB_WORD.test(masked)) return false;
  const programs = commandsIn(withoutRedirections(lines)).map(({ argv }) => argv);
  const others = programs.filter((argv) => !localCurl(argv));
  return others.length < programs.length && !others.some(leaves);
}
