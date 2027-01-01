// All direct and propagated occurrences share one coordinate system and union.
import { assert } from "./assert.ts";
import { ScanBudgetExceeded, type LocatedFinding } from "./rules.ts";

export interface SpanEdit {
  start: number;
  end: number;
  replacement: string;
  secret: boolean;
}
export interface ScalarEnvelope {
  start: number;
  end: number;
  jsonKind: "json-string" | "json-number";
}
export interface PlanInput {
  text: string;
  findings: LocatedFinding[];
  trips: Array<{ start: number; end: number }>;
  replacementFor: (finding: LocatedFinding) => string;
  omissionLabel?: (start: number, end: number) => string;
  scalars?: ScalarEnvelope[];
  checkBudget?: () => void;
}
export function isIdentifierChar(ch: string): boolean {
  return /[\p{L}\p{N}_]/u.test(ch);
}
function before(text: string, at: number): string {
  const last = text.charCodeAt(at - 1);
  return text.slice(at - (last >= 0xdc00 && last <= 0xdfff ? 2 : 1), at);
}
type PlanRange = { start: number; end: number; members: LocatedFinding[]; omission: boolean };

function jsonKind(f: LocatedFinding): string | undefined {
  return (f as LocatedFinding & { jsonKind?: string }).jsonKind;
}

// Every finding and trip is a whole-integer span inside the text, and each
// finding's value is the text it spans.
function offsetsValid(input: PlanInput): boolean {
  const { text } = input;
  const valid = (f: { start: number; end: number }) =>
    Number.isInteger(f.start) &&
    Number.isInteger(f.end) &&
    f.start >= 0 &&
    f.end <= text.length &&
    f.start < f.end;
  return (
    input.findings.every((f) => valid(f) && text.slice(f.start, f.end) === f.secretValue) &&
    input.trips.every(valid)
  );
}

// Index of the first scalar that ends after `at`. A document's scalars stand in
// order and never overlap, so it is found by halving: reading all of them for
// every span made a JSON list of a few thousand records take seconds.
function scalarEndingAfter(scalars: ScalarEnvelope[], at: number): number {
  let low = 0;
  let high = scalars.length;
  while (low < high) {
    const mid = (low + high) >> 1;
    if (scalars[mid]!.end > at) high = mid;
    else low = mid + 1;
  }
  return low;
}

// Each finding's own span, then every other occurrence of its value.
function collectRanges(input: PlanInput, check: () => void): PlanRange[] {
  const { text, findings, scalars = [] } = input;
  const ranges: PlanRange[] = [];
  const add = (f: LocatedFinding, start: number, end: number) => {
    check();
    // Promote an edit to the raw envelope of a JSON scalar it touches when it
    // cannot be made in place: a number, a span over the quotes, or one that
    // holds or splits an escape. An edit wholly inside a string's plain text
    // stays as it is. Promoted always, `{"command":"ls host.internal"}` came
    // out as one made-up word for the whole command, which the model could
    // not read, and its quoting back was learned as a value of its own. Final
    // JSON validation is still necessary for unions crossing property or
    // container boundaries.
    for (let i = scalarEndingAfter(scalars, start); i < scalars.length; i++) {
      const scalar = scalars[i]!;
      if (scalar.start >= end) break;
      if (inPlainString(text, scalar, start, end)) continue;
      start = Math.min(start, scalar.start);
      end = Math.max(end, scalar.end);
    }
    ranges.push({ start, end, members: [f], omission: false });
  };
  for (const f of findings) add(f, f.start, f.end);
  const values = propagatedValues(findings);
  const startsOf = finder(text, [...values.keys()], check);
  for (const [value, f] of values) {
    // A captured fragment can be much shorter than the full sensitive value (for
    // example, a one-character local part of user@host). Propagating such a
    // fragment replaces unrelated text. The exact finding is already covered by
    // the direct range above, so only propagate specific values.
    if (value.length < 2) continue;
    for (const idx of startsOf(value)) {
      const end = idx + value.length;
      if (
        f.category === "pii" &&
        (isIdentifierChar(before(text, idx)) ||
          isIdentifierChar(String.fromCodePoint(text.codePointAt(end) ?? 0)))
      )
        continue;
      add(f, idx, end);
    }
  }
  for (const t of input.trips) ranges.push({ ...t, members: [], omission: true });
  return ranges;
}

// Whether [start, end) lies inside a JSON string's quotes, holds no escape,
// and does not begin inside one (just after a backslash, or in a \\u escape's
// hex digits).
function inPlainString(text: string, scalar: ScalarEnvelope, start: number, end: number): boolean {
  if (scalar.jsonKind !== "json-string" || start <= scalar.start || end >= scalar.end) return false;
  if (text.slice(start, end).includes("\\")) return false;
  for (let q = Math.max(scalar.start + 1, start - 5); q < start; q++) {
    if (text[q] !== "\\") continue;
    let run = 0;
    while (text[q - 1 - run] === "\\") run++;
    if (run % 2 === 0 && q + (text[q + 1] === "u" ? 6 : 2) > start) return false;
  }
  return true;
}

// Every start of `value` in `text`, overlapping ones included, since each
// can stretch the masked span past the one before it. A short value is cheap to
// find again from each start, so `indexOf` it. A long one is not: a finding can
// be a whole 64K scan window, and in periodic text (base64 of repeated prose)
// it recurs every few dozen characters, so a fresh search per start compared
// billions of characters. Knuth-Morris-Pratt finds them all in one pass.
export function occurrences(text: string, value: string, check: () => void): number[] {
  const found: number[] = [];
  if (value.length <= 64) {
    for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
      check();
      found.push(at);
    }
    return found;
  }
  const fail = new Int32Array(value.length);
  for (let i = 1, k = 0; i < value.length; i++) {
    while (k > 0 && value[i] !== value[k]) k = fail[k - 1]!;
    if (value[i] === value[k]) k++;
    fail[i] = k;
  }
  for (let i = 0, k = 0; i < text.length; i++) {
    while (k > 0 && text[i] !== value[k]) k = fail[k - 1]!;
    if (text[i] === value[k]) k++;
    if (k === value.length) {
      check();
      found.push(i - k + 1);
      k = fail[k - 1]!;
    }
  }
  return found;
}

// Below this many values, one native search each is faster than the tree.
const TREE_VALUES_MIN = 128;
const TREE_VALUE_CHARS_MAX = 64;

// The same answer as `occurrences` for each of `values`. A log can hold
// thousands of different addresses, and a search per value read the whole text
// once for each of them: twelve seconds for half a megabyte. Those are looked
// for together, in one pass over the text.
export function finder(
  text: string,
  values: string[],
  check: () => void,
): (value: string) => number[] {
  const short = values.filter((v) => v.length >= 2 && v.length <= TREE_VALUE_CHARS_MAX);
  const found =
    short.length < TREE_VALUES_MIN ? new Map<string, number[]>() : treeSearch(text, short, check);
  return (value) => found.get(value) ?? occurrences(text, value, check);
}

// The values as a tree of characters, walked from every position of the text.
// Each node is an index into flat arrays: its character, its first child, its
// next sibling, and which value ends there (-1 for none).
function treeSearch(text: string, values: string[], check: () => void): Map<string, number[]> {
  const size = values.reduce((sum, v) => sum + v.length, 1);
  const chars = new Uint16Array(size);
  const child = new Int32Array(size);
  const sibling = new Int32Array(size);
  const ends = new Int32Array(size).fill(-1);
  const step = (node: number, ch: number) => {
    let next = child[node]!;
    while (next !== 0 && chars[next] !== ch) next = sibling[next]!;
    return next;
  };
  let nodes = 1;
  values.forEach((value, which) => {
    let node = 0;
    for (let i = 0; i < value.length; i++) {
      const ch = value.charCodeAt(i);
      let next = step(node, ch);
      if (next === 0) {
        next = nodes++;
        chars[next] = ch;
        sibling[next] = child[node]!;
        child[node] = next;
      }
      node = next;
    }
    ends[node] = which;
  });
  const starts: number[][] = values.map(() => []);
  for (let at = 0; at < text.length; at++) {
    if ((at & 0xfff) === 0) check();
    let node = step(0, text.charCodeAt(at));
    for (let i = at + 1; node !== 0; i++) {
      if (ends[node]! >= 0) starts[ends[node]!]!.push(at);
      if (i >= text.length) break;
      node = step(node, text.charCodeAt(i));
    }
  }
  return new Map(values.map((value, which) => [value, starts[which]!]));
}

// Values to find again elsewhere in the text, each with the finding that
// names it (a secret wins over PII).
function propagatedValues(findings: LocatedFinding[]): Map<string, LocatedFinding> {
  const values = new Map<string, LocatedFinding>();
  for (const f of findings) {
    // Numeric document fields are classified by their label, not by numeric
    // equality with unrelated counters or protocol-looking document fields.
    if (jsonKind(f) === "json-number") continue;
    // The localized customer rule also captures short numeric IDs in prose
    // and raw JSON. Their labels classify them, not equal counts elsewhere.
    if (f.ruleId === "pii-customer-number" && /^[0-9０-９]+$/.test(f.secretValue)) continue;
    const keys = [f.secretValue];
    if (jsonKind(f) === "json-string") {
      keys.push(JSON.parse(f.secretValue) as string, f.secretValue.slice(1, -1));
    }
    for (const value of keys) {
      if (!value) continue;
      const prior = values.get(value);
      if (!prior || f.category === "secret") values.set(value, f);
    }
  }
  return values;
}

function unionRanges(ranges: PlanRange[], check: () => void): PlanRange[] {
  ranges.sort((a, b) => a.start - b.start || a.end - b.end);
  const merged: PlanRange[] = [];
  for (const r of ranges) {
    check();
    const last = merged.at(-1);
    if (last && r.start < last.end) {
      last.end = Math.max(last.end, r.end);
      last.omission ||= r.omission;
      last.members.push(...r.members);
    } else merged.push({ ...r, members: [...r.members] });
  }
  return merged;
}

function editFor(input: PlanInput, r: PlanRange): SpanEdit {
  if (r.omission)
    return {
      start: r.start,
      end: r.end,
      secret: true,
      replacement:
        input.omissionLabel?.(r.start, r.end) ??
        `[ithildin: omitted ${r.end - r.start} chars (scan budget exceeded)]`,
    };
  const secret = r.members.some((f) => f.category === "secret");
  // The stand-in is minted for the rule that found the whole span. A home
  // directory is found whole by one rule and its last part by several user
  // rules; picked by name alone, a user rule won and minted a user stand-in
  // for the whole path, so "/home/" itself came out as a made-up word in every
  // system prompt that names the working directory. A remembered value
  // (swappedFindings) ranks below a scanning rule over the same span: it
  // carries the rule id it was learned under, and a home path learned before
  // that fix still said "user", so the memory alone kept "/home/" masked.
  const whole = (f: LocatedFinding) =>
    f.start === r.start && f.end === r.end ? (f.matchRedacted === "[swapped]" ? 1 : 0) : 2;
  const rep = [...r.members].sort((a, b) =>
    a.category !== b.category
      ? a.category === "secret"
        ? -1
        : 1
      : whole(a) - whole(b) || a.ruleId.localeCompare(b.ruleId),
  )[0]!;
  const scalars = input.scalars ?? [];
  const nearest = scalars[scalarEndingAfter(scalars, r.start)];
  const scalar = nearest?.start === r.start && nearest.end === r.end ? nearest : undefined;
  const finding = {
    ...rep,
    start: r.start,
    end: r.end,
    secretValue: input.text.slice(r.start, r.end),
    category: secret ? ("secret" as const) : ("pii" as const),
    jsonKind: scalar?.jsonKind,
  };
  let replacement = input.replacementFor(finding);
  // Made in place inside a string, a stand-in is written as that string's text.
  if (
    !scalar &&
    /["\\\u0000-\u001f]/.test(replacement) &&
    nearest?.jsonKind === "json-string" &&
    nearest.start < r.start &&
    r.end < nearest.end
  )
    replacement = JSON.stringify(replacement).slice(1, -1);
  return { start: r.start, end: r.end, secret, replacement };
}

export function planRedaction(input: PlanInput): { text: string; edits: SpanEdit[] } {
  const { text } = input;
  // The whole text withheld: offsets the scan got wrong, or the scan budget
  // running out while the edits were planned (checkBudget throws). Named for
  // which, as a trip read "invalid scan offsets" in what the model was sent.
  const omit = (why = "invalid scan offsets") => {
    const replacement = `[ithildin: omitted ${text.length} chars (${why})]`;
    return {
      text: replacement,
      edits: [{ start: 0, end: text.length, replacement, secret: true }],
    };
  };
  if (!offsetsValid(input)) return omit();
  try {
    const check = () => input.checkBudget?.();
    check();
    const merged = unionRanges(collectRanges(input, check), check);
    const edits = merged.map((r) => {
      check();
      return editFor(input, r);
    });
    let out = "",
      cursor = 0;
    for (const e of edits) {
      check();
      assert(
        cursor <= e.start && e.start < e.end && e.end <= text.length,
        "edits ordered, in text",
      );
      out += text.slice(cursor, e.start) + e.replacement;
      cursor = e.end;
    }
    return { text: out + text.slice(cursor), edits };
  } catch (error) {
    return omit(error instanceof ScanBudgetExceeded ? "scan budget exceeded" : undefined);
  }
}
