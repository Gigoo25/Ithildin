// The leak watch: strings that must never leave this machine. Each outgoing
// request is checked after redaction, so a hit means masking missed the
// string. It tests the masking from outside, which the footer and the
// self-test cannot: they count what was caught, and a miss leaves no trace.
//
// Two lists are watched:
//
//   known   the values the engine promises to mask everywhere: your
//           inventory, and what the proxy reads from this machine (its user
//           name, host name, home directory, git remotes, SSH hosts). It
//           needs no setup. A hit is flagged on the dashboard and never
//           blocks the request.
//   terms   strings you add under "watch" in config.json, beside the
//           inventory:
//
//             "watch": {
//               "terms": ["acme-internal.example", "Project Falcon"],
//               "action": "flag",
//               "known": true
//             }
//
// terms are plain text, matched case-insensitively anywhere in a text, even
// inside a longer word. Each has at least MIN_TERM_CHARS characters, and at
// most TERMS_MAX are read. action is "flag" (the default), which shows the
// hit on the dashboard and sends the request, or "block", which also refuses
// the request. known is true by default; false stops that list.
//
// Checked: every string in the request body, and the path and query. Not
// checked: headers (they carry the user's own credentials), and a value sent
// encoded (base64, hex). A string is a hit wherever it sits, thinking blocks
// included, since those go out unscanned. Skipped for a prompt that carries
// [allow-pii] or [allow-all]: the user lifted masking on purpose.
//
// Read again whenever the file changes. The engine ignores the section.

import { encodedBlocks } from "../engine/lib/encoded.ts";
import { inventoryLiterals, readConfigFile } from "../engine/lib/rules.ts";
import { memoHash } from "./memo-hash.ts";
import { configKey, guardConfigFile } from "./policy.ts";

export const MIN_TERM_CHARS = 3;
export const MIN_KNOWN_CHARS = 4;
export const TERMS_MAX = 200;
// Places reported per string in one request, and hits reported per request.
const LOCATIONS_PER_TERM = 3;
const HITS_MAX = 20;
// A little past the deepest body the proxy forwards (JSON_DEPTH_MAX in server.ts).
const DEPTH_MAX = 260;
const TOKEN = /[\p{L}\p{N}_]+/gu;
const TOKEN_CHAR = /[\p{L}\p{N}_]/u;

export type WatchAction = "flag" | "block";

export interface WatchPolicy {
  terms: string[];
  action: WatchAction;
  known: boolean;
  knownAction: WatchAction;
  // What was wrong with the section, already left out.
  problems: string[];
}

// A value the engine masks, and how: the match rules of its inventory entry.
export interface KnownValue {
  literal: string;
  caseSensitive: boolean;
  token: boolean;
}

export interface WatchHit {
  // The string found. It is only handed on to be cut to a preview.
  value: string;
  source: "watch" | "known";
  // `messages[3].content[0].text`, `path` or `query`.
  where: string;
  // Where in that string it starts, so the dashboard can show it in the body
  // it already has, without being sent the string.
  start: number;
}

function empty(problems: string[] = []): WatchPolicy {
  return { terms: [], action: "flag", known: true, knownAction: "flag", problems };
}

const WATCH_KEYS = new Set(["terms", "action", "known", "knownAction"]);

export function parseWatchPolicy(config: unknown): WatchPolicy {
  const watch = (config as { watch?: unknown } | undefined)?.watch;
  if (watch === undefined) return empty();
  if (!watch || typeof watch !== "object" || Array.isArray(watch))
    return empty([`"watch" must be an object`]);
  const record = watch as Record<string, unknown>;
  const policy = empty();
  for (const key of Object.keys(record))
    if (!WATCH_KEYS.has(key)) policy.problems.push(`"watch.${key}" is not a watch setting`);
  readAction(record.action, policy);
  readKnown(record.known, policy);
  readKnownAction(record.knownAction, policy);
  readTerms(record.terms, policy);
  return policy;
}

function readAction(value: unknown, policy: WatchPolicy): void {
  if (value === undefined) return;
  if (value === "flag" || value === "block") policy.action = value;
  else policy.problems.push(`"watch.action" must be "flag" or "block"`);
}

function readKnown(value: unknown, policy: WatchPolicy): void {
  if (value === undefined) return;
  if (typeof value === "boolean") policy.known = value;
  else policy.problems.push(`"watch.known" must be true or false`);
}

function readKnownAction(value: unknown, policy: WatchPolicy): void {
  if (value === undefined) return;
  if (value === "flag" || value === "block") policy.knownAction = value;
  else policy.problems.push(`"watch.knownAction" must be "flag" or "block"`);
}

function readTerms(value: unknown, policy: WatchPolicy): void {
  if (value === undefined) return;
  if (!Array.isArray(value)) {
    policy.problems.push(`"watch.terms" must be a string array`);
    return;
  }
  const seen = new Set<string>();
  for (const term of value) {
    if (typeof term !== "string") policy.problems.push(`"watch.terms" must be a string array`);
    else if ([...term].length < MIN_TERM_CHARS)
      policy.problems.push(`"watch.terms": an entry is under ${MIN_TERM_CHARS} characters`);
    else if (!seen.has(term.toLowerCase())) {
      seen.add(term.toLowerCase());
      policy.terms.push(term);
    }
  }
  if (policy.terms.length > TERMS_MAX) {
    policy.problems.push(`"watch.terms" has more than ${TERMS_MAX} entries, keeping the first`);
    policy.terms.length = TERMS_MAX;
  }
}

let cached: { key: string; policy: WatchPolicy } | undefined;

// The policy in force: the file's, re-read when its path, mtime or size moves.
export function watchPolicy(): WatchPolicy {
  const file = guardConfigFile();
  const key = configKey(file);
  if (cached?.key !== key) {
    const policy = key.endsWith("\0absent")
      ? empty()
      : parseWatchPolicy(readConfigFile(file, "user config"));
    for (const problem of policy.problems)
      process.stderr.write(`ithildin: user config: ${problem}, ignoring\n`);
    cached = { key, policy };
  }
  return cached.policy;
}

// The values the engine masks wherever it scans, from its inventory.
export function knownValues(): KnownValue[] {
  const seen = new Set<string>();
  const found: KnownValue[] = [];
  for (const { literal, caseSensitive, token } of inventoryLiterals()) {
    const key = `${caseSensitive}\0${token}\0${caseSensitive ? literal : literal.toLowerCase()}`;
    if ([...literal].length < MIN_KNOWN_CHARS || !TOKEN_CHAR.test(literal) || seen.has(key))
      continue;
    seen.add(key);
    found.push({ literal, caseSensitive, token });
  }
  return found;
}

// Known values by their first word, so one pass over a text finds them all.
// `lead` is how much of a value comes before that word. A value that may match
// inside a longer word has no first word to look up, so those are kept apart.
type Candidate = KnownValue & { text: string; lead: number };
interface KnownIndex {
  byWord: Map<string, Candidate[]>;
  loose: Candidate[];
  // Whether any word-bounded value ignores case: the lowercased pass is
  // skipped when none does.
  insensitive: boolean;
}

function indexKnown(values: KnownValue[]): KnownIndex {
  const index: KnownIndex = { byWord: new Map(), loose: [], insensitive: false };
  for (const value of values) {
    const first = new RegExp(TOKEN).exec(value.literal)!;
    const text = value.caseSensitive ? value.literal : value.literal.toLowerCase();
    const candidate = { ...value, text, lead: first.index };
    if (!value.token) {
      index.loose.push(candidate);
      continue;
    }
    const word = value.caseSensitive ? first[0] : first[0].toLowerCase();
    if (!value.caseSensitive) index.insensitive = true;
    const listed = index.byWord.get(word);
    if (listed) listed.push(candidate);
    else index.byWord.set(word, [candidate]);
  }
  return index;
}

// Whether a word-bounded value stands at `start` of the text.
function stands(text: string, candidate: Candidate, start: number): boolean {
  if (start < 0 || !text.startsWith(candidate.text, start)) return false;
  const end = start + candidate.text.length;
  return !TOKEN_CHAR.test(text[start - 1] ?? "") && !TOKEN_CHAR.test(text[end] ?? "");
}

function knownIn(text: string, index: KnownIndex): Map<string, number> {
  const found = new Map<string, number>();
  if (index.byWord.size === 0 && index.loose.length === 0) return found;
  const lower = text.toLowerCase();
  const sameLen = lower.length === text.length;
  const add = (literal: string, start: number) => {
    if (!found.has(literal)) found.set(literal, start);
  };
  // Each value is looked up in the string it is compared in: lowercasing can
  // lengthen a text ("İ"), and a word's place in one is then not its place in
  // the other.
  const scan = (subject: string, caseSensitive: boolean) => {
    for (const match of subject.matchAll(TOKEN)) {
      const candidates = index.byWord.get(match[0]);
      if (!candidates) continue;
      for (const candidate of candidates) {
        const start = match.index - candidate.lead;
        if (candidate.caseSensitive === caseSensitive && stands(subject, candidate, start))
          add(candidate.literal, caseSensitive || sameLen ? start : -1);
      }
    }
  };
  scan(text, true);
  if (index.insensitive) scan(lower, false);
  for (const candidate of index.loose) {
    const start = (candidate.caseSensitive ? text : lower).indexOf(candidate.text);
    if (start >= 0) add(candidate.literal, candidate.caseSensitive || sameLen ? start : -1);
  }
  return found;
}

function termsIn(text: string, terms: string[]): Array<[string, number]> {
  const lower = text.toLowerCase();
  const out: Array<[string, number]> = [];
  for (const term of terms) {
    const start = lower.indexOf(term.toLowerCase());
    if (start >= 0) out.push([term, start]);
  }
  return out;
}

function decoded(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

interface Scan {
  terms: string[];
  index: KnownIndex;
  hits: WatchHit[];
  counts: Map<string, number>;
}

function note(scan: Scan, found: Omit<WatchHit, "start">, start: number): void {
  const key = `${found.source}\0${found.value}`;
  const count = scan.counts.get(key) ?? 0;
  if (count >= LOCATIONS_PER_TERM || scan.hits.length >= HITS_MAX) return;
  scan.counts.set(key, count + 1);
  scan.hits.push({ ...found, start });
}

// What each string held when it was last scanned, for the lists it was
// scanned with. A request carries the whole conversation again, so nearly
// every string in it was scanned on the request before. Keyed by a seeded
// 64-bit hash, so the map does not hold every conversation a second time.
// Short strings cost less to scan than to hash, so they are not kept.
const MEMO_MIN_CHARS = 32;
const MEMO_MAX = 50_000;
const memoKey = memoHash();
type MatchList = Array<[string, number]>;
const memo = {
  lists: "",
  index: indexKnown([]),
  found: new Map<number | bigint, [MatchList, MatchList]>(),
};

function memoFor(terms: string[], known: KnownValue[]): KnownIndex {
  const lists = JSON.stringify([terms, known]);
  if (lists !== memo.lists) {
    memo.lists = lists;
    memo.index = indexKnown(known);
    memo.found.clear();
  }
  return memo.index;
}

function scanMatches(scan: Scan, text: string): [MatchList, MatchList] {
  const terms = new Map<string, number>(termsIn(text, scan.terms));
  const known = knownIn(text, scan.index);
  for (const block of encodedBlocks(text)) {
    for (const part of block.decoded) {
      for (const [term] of termsIn(part, scan.terms)) if (!terms.has(term)) terms.set(term, -1);
      for (const [lit] of knownIn(part, scan.index)) if (!known.has(lit)) known.set(lit, -1);
    }
  }
  return [[...terms], [...known]];
}

function foundIn(scan: Scan, text: string): [MatchList, MatchList] {
  if (text.length < MEMO_MIN_CHARS) return scanMatches(scan, text);
  const key = memoKey(text);
  const known = memo.found.get(key);
  if (known) return known;
  if (memo.found.size >= MEMO_MAX) memo.found.clear();
  const found = scanMatches(scan, text);
  memo.found.set(key, found);
  return found;
}

function scanText(scan: Scan, text: string, where: string): void {
  const [terms, known] = foundIn(scan, text);
  for (const [value, start] of terms) note(scan, { value, source: "watch", where }, start);
  for (const [value, start] of known) note(scan, { value, source: "known", where }, start);
}

function walk(scan: Scan, value: unknown, path: string, depth: number): void {
  if (typeof value === "string") scanText(scan, value, path);
  else if (depth < DEPTH_MAX && value && typeof value === "object") {
    const isArray = Array.isArray(value);
    for (const [key, child] of Object.entries(value)) {
      const next = isArray ? `${path}[${key}]` : path ? `${path}.${key}` : key;
      if (!isArray) scanText(scan, key, `${next} (key)`);
      walk(scan, child, next, depth + 1);
    }
  }
}

// Every watched string in the request about to be sent: in its redacted body
// (as parsed JSON), its path and its query. `known` lists the values to hold
// to the engine's promise; leave it empty to watch the terms alone.
export function findWatched(
  policy: Pick<WatchPolicy, "terms">,
  known: KnownValue[],
  target: { body: unknown; path: string; search: string },
): WatchHit[] {
  const index = memoFor(policy.terms, known);
  const scan: Scan = { terms: policy.terms, index, hits: [], counts: new Map() };
  walk(scan, target.body, "", 0);
  scanText(scan, decoded(target.path), "path");
  scanText(scan, decoded(target.search), "query");
  return scan.hits;
}
