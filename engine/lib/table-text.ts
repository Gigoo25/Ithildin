// Tables and forms: a spreadsheet paste, a CSV file, a query's output, a list
// of `label: value` lines. A ZIP, a bare ten-digit phone or a street without a
// suffix has no shape a rule can trust, but the name it stands under says what
// it is (column-names.ts).
import { isColumnName, kindsOf, pickValues, type Kind } from "./column-names.ts";
import { assertScanBudget, type LocatedFinding } from "./rules.ts";

export type Cell = { start: number; end: number };
type Row = { cells: Cell[]; next: number };
// `named`: how many of its names are personal.
type Table = { findings: LocatedFinding[]; next: number; named: number };
type Kinds = Array<Kind | undefined>;

// A tab pasted into a chat or a terminal often arrives as four spaces, one run
// per tab, so blank cells still count.
const PASTED_TAB = "    ";
const DELIMITERS = ["\t", "│", "┃", "|", PASTED_TAB, ",", ";"] as const;
const HEADER_MAX_CHARS = 16_384;
const QUOTED_MAX_CHARS = 16_384;

// The end of a quoted cell opened at `at`, or -1 when nothing closes it.
function quoteEnd(text: string, at: number): number {
  const stop = Math.min(text.length, at + QUOTED_MAX_CHARS);
  for (let i = at + 1; i < stop; i++) {
    if (text[i] !== '"') continue;
    if (text[i + 1] === '"') i++;
    else return i + 1;
  }
  return -1;
}

function lineEnd(text: string, from: number): number {
  const newline = text.indexOf("\n", from);
  return newline < 0 ? text.length : newline;
}

function readRow(text: string, from: number, delimiter: string): Row {
  const cells: Cell[] = [];
  let start = from;
  for (;;) {
    let end = start;
    if (text[start] === '"') end = Math.max(start, quoteEnd(text, start));
    while (end < text.length && text[end] !== "\n" && !text.startsWith(delimiter, end)) end++;
    cells.push({ start, end });
    if (end >= text.length || text[end] === "\n") return { cells, next: end + 1 };
    start = end + delimiter.length;
  }
}

// The words of a line that two or more spaces part.
function readChunks(text: string, from: number): Row {
  const end = lineEnd(text, from);
  const cells = [...text.slice(from, end).matchAll(/\S+(?: \S+)*/g)].map((match) => ({
    start: from + match.index,
    end: from + match.index + match[0].length,
  }));
  return { cells, next: end + 1 };
}

// The cell without its padding, its quotes, a header's markdown, and the
// `="…"` a sheet writes to keep a long number as text.
function inner(text: string, { start, end }: Cell): Cell {
  const raw = text.slice(start, end);
  const open = /^\s*(?:"?=""?|["'`]|\*\*)?\s*/.exec(raw)![0].length;
  const close = /(?:["'`\s]|\*\*)*$/.exec(raw.slice(open))![0].length;
  return { start: start + open, end: end - close };
}

const HEADER_NAME = /^(?=[^]*[\p{L}\d])[\p{L}\d[*(][\p{L}\p{M}\p{N} _./#()[\]'&?:*+,°º-]{0,63}$/u;
// "account found, safe to use", "email and equipment.": said, not a name.
const SENTENCE = /, .*\b(?:to|the|an?|no|not|must|does|is|use|when|but|has)\b|\b(?:and|or) .*\.$/;
const balanced = (name: string) => name.split("(").length === name.split(")").length;

// A header is short names, nearly all distinct, at least one of them personal.
// The first cell may be a line number, which a file read adds to every row.
function headerKinds(text: string, row: Row): Kinds | undefined {
  if (row.cells.length < 2) return undefined;
  const names = row.cells.map((cell) => {
    const { start, end } = inner(text, cell);
    return text.slice(start, end);
  });
  const filled = names.filter((name, i) => name && !(i === 0 && /^\d+$/.test(name)));
  if (filled.length < 2 || new Set(filled).size * 2 <= filled.length) return undefined;
  if (!filled.every((name) => HEADER_NAME.test(name) && balanced(name))) return undefined;
  // A list in a sentence: "The customer name, city, and zip are kept."
  if (filled.some((name) => /^(?:and|or|the|a|an|but|then) /i.test(name))) return undefined;
  if (filled.some((name) => SENTENCE.test(name))) return undefined;
  const kinds = kindsOf(names);
  return kinds.some(Boolean) ? kinds : undefined;
}

export function cellFindings(text: string, cell: Cell, kind: Kind | undefined): LocatedFinding[] {
  const { start, end } = inner(text, cell);
  if (!kind || end <= start) return [];
  return pickValues(kind, text.slice(start, end)).map(({ ruleId, value, at }) => ({
    ruleId,
    description: "Value under a personal label",
    category: "pii",
    matchRedacted: "****",
    secretValue: value,
    score: 1,
    start: start + at,
    end: start + at + value.length,
  }));
}

const RULE_LINE = /^[\s|+:=\u2500-\u257f-]+$/;
const isRule = (line: string) => line.trim() !== "" && RULE_LINE.test(line);

// Commas and semicolons are in prose and code, so there every row has to have
// as many cells as the header, and two columns are a table only when both are
// personal. A pasted sheet drops its trailing blanks.
function fits(delimiter: string, header: Row, row: Row, kinds: Kinds): boolean {
  if (delimiter === "\t" || delimiter === PASTED_TAB) return row.cells.length > 1;
  if (row.cells.length !== header.cells.length) return false;
  return !/[,;]/.test(delimiter) || header.cells.length > 2 || kinds.every(Boolean);
}

// Another line of a list of columns, not a row that happens to name one.
function namesColumns(text: string, row: Row): boolean {
  const cells = row.cells.map((cell) => inner(text, cell)).filter(({ start, end }) => end > start);
  const names = cells.filter(({ start, end }) => isColumnName(text.slice(start, end)));
  return names.length * 2 >= cells.length && names.length > 0;
}

// The rows under a header at `from`, or undefined when there is none.
function readTable(
  text: string,
  from: number,
  delimiter: string,
  check: () => void,
): Table | undefined {
  const header = readRow(text, from, delimiter);
  const first = header.cells[0]!;
  // Indented text; a table set in from the margin is read by its columns.
  if (delimiter === PASTED_TAB && first.start === first.end) return undefined;
  const kinds = headerKinds(text, header);
  if (!kinds) return undefined;
  const findings: LocatedFinding[] = [];
  let next = header.next;
  let rows = 0;
  while (next < text.length) {
    check();
    const row = readRow(text, next, delimiter);
    if (!isRule(text.slice(next, row.next - 1))) {
      if (!fits(delimiter, header, row, kinds)) break;
      if (namesColumns(text, row)) break;
      rows++;
      row.cells.forEach((cell, i) => findings.push(...cellFindings(text, cell, kinds[i])));
    }
    next = row.next;
  }
  return rows > 0 ? { findings, next, named: kinds.filter(Boolean).length } : undefined;
}

// Columns lined up with spaces, as `column -t` and query tools print them. A
// value belongs to the header it lies under, by its left or its right edge.
function readAligned(text: string, from: number, check: () => void): Table | undefined {
  const header = readChunks(text, from);
  const kinds = headerKinds(text, header);
  if (!kinds) return undefined;
  const heads = header.cells.map(({ start, end }) => ({ start: start - from, end: end - from }));
  const findings: LocatedFinding[] = [];
  let next = header.next;
  let rows = 0;
  while (next < text.length) {
    check();
    const at = next;
    const row = readChunks(text, at);
    if (row.cells.length === 0) break;
    if (!isRule(text.slice(at, row.next - 1))) {
      const under = row.cells.map(({ start, end }) =>
        heads.findIndex((head) => head.start === start - at || head.end === end - at),
      );
      if (under.filter((i) => i >= 0).length * 2 <= under.length) break;
      rows++;
      row.cells.forEach((cell, i) => {
        // Off both edges: the last header that starts before it.
        const column =
          under[i]! >= 0 ? under[i]! : heads.findLastIndex((head) => head.start <= cell.start - at);
        findings.push(...cellFindings(text, cell, kinds[column]));
      });
    }
    next = row.next;
  }
  return rows > 0 ? { findings, next, named: kinds.filter(Boolean).length } : undefined;
}

const FIELD = new RegExp(
  String.raw`^[ \t]*(?:[-*>•] +)?[|│]?[ \t]*["'\x60]?(?:\*\*)?` +
    String.raw`(\p{L}[\p{L}\p{M}\p{N} _./#()-]{0,47}?)(?:\*\*)?["'\x60]?[ ]*` +
    String.raw`(:(?:\*\*)?(?=\s)|=(?!=)|\t|[|│]| {2,})[ \t]*(?=\S)`,
  "u",
);
// `city: row.city,`, `phone: z.string()` and `name = getName(` are code.
export const CODE = /[;{}(<,]$|^[[{(<$]|\)$|=>|^[\w$]+(?:\.[\w$]+)+$/;

// Lines that each name their value: a form, a vertical query result, a sheet
// turned on its side. Two personal labels in a run tell it from prose.
function readFields(text: string, from: number, check: () => void): Table {
  const labels: string[] = [];
  const values: Cell[][] = [];
  let next = from;
  while (next < text.length) {
    check();
    const end = lineEnd(text, next);
    const line = end - next <= HEADER_MAX_CHARS ? text.slice(next, end) : "";
    const field = FIELD.exec(line);
    if (!field && !isRule(line)) break;
    if (field) {
      const at = next + field[0].length;
      labels.push(field[1]!);
      const split = /^[\t|│]$/.test(field[2]!);
      values.push(split ? readRow(text.slice(0, end), at, field[2]!).cells : [{ start: at, end }]);
    }
    next = end + 1;
  }
  const kinds = kindsOf(labels);
  const named = kinds.filter(Boolean).length;
  const isValue = (cell: Cell) => !CODE.test(text.slice(cell.start, cell.end).trim());
  const findings =
    named > 1
      ? values.flatMap((cells, i) =>
          cells.filter(isValue).flatMap((cell) => cellFindings(text, cell, kinds[i])),
        )
      : [];
  return { findings, next, named };
}

// Runs of digits are in rows, not in headers, and most lines of a log stop here.
const ROW_DIGITS = /\d{3}/;

function tableAt(text: string, at: number, line: string, check: () => void): Table | undefined {
  if (ROW_DIGITS.test(line.replace(/^\s*\d+(?=\t)/, ""))) return undefined;
  for (const delimiter of DELIMITERS) {
    if (!line.includes(delimiter)) continue;
    // Four spaces are also how a lined-up table may part its columns.
    const table =
      (delimiter === PASTED_TAB ? readAligned(text, at, check) : undefined) ??
      readTable(text, at, delimiter, check);
    if (table) return table;
  }
  return line.includes("  ") ? readAligned(text, at, check) : undefined;
}

export function tableEdits(text: string, check = assertScanBudget): LocatedFinding[] {
  const findings: LocatedFinding[] = [];
  let at = 0;
  let fieldsReadTo = 0;
  while (at < text.length) {
    check();
    const end = lineEnd(text, at);
    let table =
      end < text.length && end - at <= HEADER_MAX_CHARS
        ? tableAt(text, at, text.slice(at, end), check)
        : undefined;
    if (at >= fieldsReadTo) {
      const fields = readFields(text, at, check);
      fieldsReadTo = Math.max(fields.next, end + 1);
      // `Name | Phone | City` also reads as a field, and the first line of a
      // sheet on its side as a header: whichever names more is right.
      if (fields.named > Math.max(1, table?.named ?? 0)) table = fields;
    }
    if (table) findings.push(...table.findings);
    at = table ? table.next : end + 1;
  }
  return findings;
}
