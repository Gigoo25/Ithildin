// Values named inside a line instead of by a header above them: `name="x"`,
// `'phone': '…'`, `<zip>…</zip>`, a list of columns followed by lists of
// values, `Name: x, Phone: y`, and a label on the line above its value.
import { areCounts, kindsOf } from "./column-names.ts";
import type { LocatedFinding } from "./rules.ts";
import { cellFindings, CODE, type Cell } from "./table-text.ts";

type Named = Cell & { label: string };
// Labels further apart than this are not read together.
const GROUP_GAP = 160;
const LIST_MAX_CHARS = 16_384;

function groupFindings(text: string, group: Named[], least: number): LocatedFinding[] {
  const kinds = kindsOf(group.map(({ label }) => label));
  if (kinds.filter(Boolean).length < least) return [];
  const values = group.map(({ start, end }) => text.slice(start, end));
  if (areCounts(kinds, values)) return [];
  // `NAME: "NAME"` in an enum, `roleName: "roleName"`.
  const plain = (part: string) => part.toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");
  return group.flatMap((cell, i) =>
    plain(text.slice(cell.start, cell.end)) === plain(cell.label)
      ? []
      : cellFindings(text, cell, kinds[i]),
  );
}

function grouped(text: string, found: Iterable<Named>, least: number): LocatedFinding[] {
  const out: LocatedFinding[] = [];
  let group: Named[] = [];
  for (const cell of found) {
    const last = group.at(-1);
    if (last && cell.start - last.end > GROUP_GAP + cell.label.length) {
      out.push(...groupFindings(text, group, least));
      group = [];
    }
    group.push(cell);
  }
  return [...out, ...groupFindings(text, group, least)];
}

function* namedBy(text: string, pattern: RegExp): Generator<Named> {
  for (const match of text.matchAll(pattern)) {
    const [start, end] = match.indices!.groups!.value!;
    if (pattern === INLINE && CODE.test(match.groups!.value!.trim())) continue;
    yield { label: match.groups!.label!, start, end };
  }
}

const LITERAL = String.raw`"(?:\\.|[^"\\\n]){0,512}"|'(?:\\.|[^'\\\n]){0,512}'|-?\d[\d.]*\b`;
const QUOTED_KEY = new RegExp(
  String.raw`(?<quote>\\?["'\x60])(?<label>[\p{L}_][^"'\x60\\\n]{0,47})\k<quote>` +
    String.raw`\s{0,8}(?::|=>?)\s{0,8}(?<value>${LITERAL}|\\"[^"\\\n]{0,512}\\")`,
  "dgu",
);
const BARE_KEY = new RegExp(
  String.raw`(?<![\w$.-])(?<label>[\p{L}_][\w-]{0,47})\s{0,4}(?::|=)\s{0,4}(?<value>${LITERAL})`,
  "dgu",
);
const ELEMENT =
  /<(?:[\w-]{1,20}:)?(?<label>[A-Za-z_][\w.-]{0,47})(?: [^<>]{0,200})?>(?<value>[^<>]{1,300})<\//dg;
// `Name: x, Phone: y`: each value runs to the comma before the next label.
const INLINE = new RegExp(
  String.raw`(?<=^|[,;|] ?|\s{2})(?<label>\p{L}[\p{L}\p{N} _.#/-]{0,31}):[ ]` +
    String.raw`(?<value>[^\n:;|]{1,120}?)` +
    String.raw`(?=[ ]*(?:$|[;|]|,[ ]?\p{L}[\p{L}\p{N} _.#/-]{0,31}:[ ]|\s{2}))`,
  "dgmu",
);

// The items of the bracketed list opened at `open`: quoted text, a number or a
// bare word each. Undefined for anything else, a nested list or a call included.
function readList(text: string, open: number): { items: Cell[]; end: number } | undefined {
  const close = text[open] === "(" ? ")" : "]";
  const item = new RegExp(
    String.raw`\s*(${LITERAL}|\x60[^\x60\n]{1,64}\x60|[\w.]+|(?=,))\s*`,
    "dy",
  );
  const items: Cell[] = [];
  let at = open + 1;
  while (at < text.length && at - open < LIST_MAX_CHARS) {
    item.lastIndex = at;
    const match = item.exec(text);
    if (!match) return undefined;
    const [start, end] = match.indices![1]!;
    items.push({ start, end });
    at = item.lastIndex;
    if (text[at] === close) return { items, end: at + 1 };
    if (text[at] !== ",") return undefined;
    at++;
  }
  return undefined;
}

const unquoted = (value: string) => value.replace(/^["'`]|["'`]$/g, "");
const isLiteral = (value: string) =>
  /^(?:["'].*["']|-?\d[\d.]*|null|none|true|false|)$/i.test(value);

// What may stand between a list of columns and its rows, and between rows.
const ROWS_FOLLOW = new RegExp(
  String.raw`^\s*(?:values\b\s*|,\s*(?:["']?(?:rows|data|values|records)["']?\s*:\s*)?` +
    String.raw`(?:\[\s*(?=\[))?)(?=[([])`,
  "i",
);

// `(name, zip) VALUES ('x', 44870), (…)`, `"columns":[…],"rows":[[…],[…]]`.
export function listEdits(text: string, check: () => void): LocatedFinding[] {
  const out: LocatedFinding[] = [];
  const opening = /[([](?=\s*["'`]?[\p{L}_])/gu;
  for (let match = opening.exec(text); match; match = opening.exec(text)) {
    check();
    const header = readList(text, match.index);
    if (!header || header.items.length < 2) continue;
    const labels = header.items.map(({ start, end }) => unquoted(text.slice(start, end)));
    const kinds = kindsOf(labels);
    if (!kinds.some(Boolean)) continue;
    let at = header.end;
    for (;;) {
      const gap = ROWS_FOLLOW.exec(text.slice(at, at + 48));
      const row = gap && readList(text, at + gap[0].length);
      if (!row || row.items.length !== labels.length) break;
      if (!row.items.every(({ start, end }) => isLiteral(text.slice(start, end)))) break;
      row.items.forEach((cell, i) => out.push(...cellFindings(text, cell, kinds[i])));
      at = row.end;
    }
    opening.lastIndex = Math.max(opening.lastIndex, at);
  }
  return out;
}

// The rows of an HTML table, under its <th> cells or its first row.
function htmlEdits(text: string, check: () => void): LocatedFinding[] {
  if (!/<t[hd][\s>]/i.test(text)) return [];
  const out: LocatedFinding[] = [];
  let kinds: ReturnType<typeof kindsOf> = [];
  for (const part of text.matchAll(/<table\b|<tr\b[^>]*>((?:(?!<\/?tr\b)[^]){0,16384})/gi)) {
    check();
    if (part[1] === undefined) {
      kinds = [];
      continue;
    }
    const from = part.index + part[0].length - part[1].length;
    const cells: Cell[] = [];
    for (const cell of part[1].matchAll(/<t[hd]\b[^>]*>(?:<\w+[^>]*>)*([^<]*)/dgi)) {
      const [start, end] = cell.indices![1]!;
      cells.push({ start: from + start, end: from + end });
    }
    if (kinds.length === 0) kinds = kindsOf(cells.map((c) => text.slice(c.start, c.end)));
    else cells.forEach((cell, i) => out.push(...cellFindings(text, cell, kinds[i])));
  }
  return out;
}

// A label on one line and its value on the next, as a web page copies.
function stackedEdits(text: string): LocatedFinding[] {
  const lines = [...text.matchAll(/^[ \t]*(\S[^\n]{0,119}?)[ \t]*\r?$/dgm)].map((match) => {
    const [start, end] = match.indices![1]!;
    return { start, end, label: match[1]!, kind: kindsOf([match[1]!, "phone"])[0] };
  });
  const out: LocatedFinding[] = [];
  let group: Named[] = [];
  for (let i = 0; i < lines.length; i++) {
    const [line, value] = [lines[i]!, lines[i + 1]];
    if (
      line.kind &&
      line.label.length <= 40 &&
      !/[:,.;]$|\d{3}/.test(line.label) &&
      value &&
      !value.kind
    ) {
      group.push({ label: line.label, start: value.start, end: value.end });
      i++;
      continue;
    }
    out.push(...groupFindings(text, group, 2));
    group = [];
  }
  return [...out, ...groupFindings(text, group, 2)];
}

// `home_phone  9120 [('4195550142', 31), …]`: a column, and its commonest values.
const PROFILE = new RegExp(
  String.raw`^[ \t]*["'\x60]?(?<label>\p{L}[\w .-]{0,47}?)["'\x60]?[ \t]*[:=]?[ \t]*` +
    String.raw`(?:[\d,]{1,12}[ \t]+)?(?:Counter\()?` +
    String.raw`\[(?=\([^()\n]{0,512}, ?\d+\))(?<pairs>[^\n]{1,16384})`,
  "dgmu",
);
const PAIR = /\((?<value>"[^"\n]{0,512}"|'[^'\n]{0,512}'|\d+), ?\d+\)/dg;

function profileEdits(text: string): LocatedFinding[] {
  return [...text.matchAll(PROFILE)].flatMap((match) => {
    const kind = kindsOf([match.groups!.label!, "phone"])[0];
    if (!kind) return [];
    const from = match.indices!.groups!.pairs![0];
    return [...match.groups!.pairs!.matchAll(PAIR)].flatMap((pair) => {
      const [start, end] = pair.indices!.groups!.value!;
      return cellFindings(text, { start: from + start, end: from + end }, kind);
    });
  });
}

export function labelEdits(text: string, check: () => void): LocatedFinding[] {
  check();
  const found = [
    ...grouped(text, namedBy(text, QUOTED_KEY), 1),
    ...grouped(text, namedBy(text, BARE_KEY), 2),
    ...grouped(text, namedBy(text, INLINE), 2),
  ];
  check();
  found.push(...profileEdits(text));
  if (text.includes("</")) found.push(...grouped(text, namedBy(text, ELEMENT), 1));
  return [...found, ...htmlEdits(text, check), ...stackedEdits(text), ...listEdits(text, check)];
}
