// Structured DOCUMENT text only. It never traverses provider numeric fields.
import { assertScanBudget, type Category, type LocatedFinding } from "./rules.ts";
import type { ScalarEnvelope } from "./redaction-spans.ts";
import { isCodeAnnotation } from "./misreads.ts";
import { areCounts, kindsOf, pickValues, type Kind } from "./column-names.ts";
const SECRET_LABELS = new Set([
  "password",
  "passwd",
  "pwd",
  "passphrase",
  "clientpassword",
  "dbpassword",
  "clientsecret",
  "apisecret",
  "appsecret",
  "sharedsecret",
  "jwtsecret",
  "oauthsecret",
  "signingsecret",
  "webhooksecret",
  "apikey",
  "apitoken",
  "secretkey",
  "signingkey",
  "encryptionkey",
  "masterkey",
  "servicekey",
  "accesstoken",
  "refreshtoken",
  "authtoken",
  "bearertoken",
  "sessiontoken",
  "oauthtoken",
  "idtoken",
  "privatekey",
]);
const PII_LABELS = new Set([
  "accountnumber",
  "bankaccountnumber",
  "passportnumber",
  "ssn",
  "socialsecuritynumber",
  "taxid",
  "nationalid",
  "driverslicense",
  "routingnumber",
  "iban",
  "creditcard",
  "creditcardnumber",
  "cardnumber",
  "dateofbirth",
  "birthdate",
  "phonenumber",
  "homeaddress",
  "streetaddress",
]);
// `password = ${DB_PASSWORD}` names where the value lives and holds none, as
// isLiteralPassword already reads it; a default (`${X:-...}`) may hold one.
const REFERENCE_ONLY = /^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$/;
// Unquoted, `password = var.db_password` (HCL) or `process.env.DB_PASSWORD`
// is an expression naming the value too. A snake_case or camelCase segment, or
// three segments, sets it apart from a dotted password such as `hunter.two`.
const PATH_ONLY = /^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+(?:\[["']?\w+["']?\])*$/;
const isReferencePath = (value: string) =>
  PATH_ONLY.test(value) &&
  (/_|[a-z][A-Z]/.test(value.replace(/^\w+\./, "")) || value.split(".").length > 2);
const normLabel = (key: string) => key.toLowerCase();
const normalize = (key: string) => normLabel(key).replace(/[_-]/g, "");
// Document ceiling for JSON inspection. Exceeding it omits the document rather
// than missing nested sensitive fields; non-JSON starting with `[` or `{`
// (logs, INI/TOML sections, code blocks) is rejected before the ceiling.
export const STRUCTURED_MAX_CHARS = 1_048_576;
const ASSIGNMENT_LINE_MAX_CHARS = 65_536;
export interface DocumentScan {
  status: "text" | "json" | "malformed" | "incomplete";
  findings: LocatedFinding[];
  scalars: ScalarEnvelope[];
  numericTypeChanges: number;
}
type Frame = { kind: "object" | "array"; key: string | null; expectKey: boolean };

// Applies one structural character to the frame stack; false for the start
// of a scalar.
function structural(ch: string, stack: Frame[]): boolean {
  const frame = stack.at(-1);
  if (/\s/.test(ch) || ch === ":") return true;
  if (ch === "{" || ch === "[") {
    if (frame) frame.key = null;
    stack.push({ kind: ch === "{" ? "object" : "array", key: null, expectKey: ch === "{" });
    return true;
  }
  if (ch === "}" || ch === "]") {
    stack.pop();
    return true;
  }
  if (ch === ",") {
    if (frame) {
      frame.key = null;
      frame.expectKey = frame.kind === "object";
    }
    return true;
  }
  return false;
}

// The scalar starting at `start`: its end, its decoded text, and its kind
// (undefined for null, true and false).
function readScalar(
  text: string,
  start: number,
  check: () => void,
): { end: number; decoded: string; jsonKind: ScalarEnvelope["jsonKind"] | undefined } {
  let i = start;
  if (text[i] === '"') {
    i++;
    while (i < text.length) {
      check();
      if (text[i] === "\\") {
        i += 2;
        continue;
      }
      if (text[i++] === '"') break;
    }
    return { end: i, decoded: JSON.parse(text.slice(start, i)), jsonKind: "json-string" };
  }
  while (i < text.length && !/[\s,\]}]/.test(text[i]!)) {
    check();
    i++;
  }
  const decoded = text.slice(start, i);
  const literal = ["null", "true", "false"].includes(decoded);
  return { end: i, decoded, jsonKind: literal ? undefined : "json-number" };
}

function fieldFinding(
  key: string,
  text: string,
  start: number,
  end: number,
  jsonKind: ScalarEnvelope["jsonKind"],
) {
  const label = normalize(key);
  const category: Category | null = SECRET_LABELS.has(label)
    ? "secret"
    : PII_LABELS.has(label)
      ? "pii"
      : null;
  if (!category) return undefined;
  // Boolean/null/empty sentinels are handled above. Nonempty explicit
  // credential values are not exempted merely because they look weak.
  return {
    ruleId: `structured-${category}-field`,
    description: "Sensitive document scalar",
    category,
    matchRedacted: "****",
    secretValue: text.slice(start, end),
    score: 1,
    start,
    end,
    jsonKind,
  };
}

type Named = { key: string; start: number; end: number; decoded: string; jsonKind: JsonKind };
type JsonKind = ScalarEnvelope["jsonKind"];

// One object's values under personal keys (column-names.ts), read together as a
// table's header is.
function namedFindings(text: string, fields: Named[]): LocatedFinding[] {
  const kinds = kindsOf(fields.map((field) => field.key));
  if (
    areCounts(
      kinds,
      fields.map((field) => field.decoded),
    )
  )
    return [];
  return fields.flatMap((field, i) => (kinds[i] ? namedFinding(text, field, kinds[i]) : []));
}

function namedFinding(text: string, field: Named, kind: Kind): LocatedFinding[] {
  const { start, end, decoded, jsonKind } = field;
  const plain = jsonKind === "json-string" && text.slice(start + 1, end - 1) === decoded;
  return pickValues(kind, decoded).map(({ ruleId, value, at }) => {
    // In place where the text holds the value as it is; else the whole scalar.
    const from = plain ? start + 1 + at : start;
    const to = plain ? from + value.length : end;
    return {
      ruleId,
      description: "Value under a personal key",
      category: "pii",
      matchRedacted: "****",
      secretValue: text.slice(from, to),
      score: 1,
      start: from,
      end: to,
      ...(plain ? {} : { jsonKind }),
    };
  });
}

// Walks parsed-valid JSON text once, recording every scalar's envelope and a
// finding for each value under a sensitive key.
function walkJson(text: string, result: DocumentScan, check: () => void): void {
  const stack: Frame[] = [];
  const objects = new Map<Frame, Named[]>();
  let i = 0;
  while (i < text.length) {
    check();
    if (structural(text[i]!, stack)) {
      i++;
      continue;
    }
    const frame = stack.at(-1);
    const start = i;
    const { end, decoded, jsonKind } = readScalar(text, start, check);
    i = end;
    if (!jsonKind) {
      if (frame) frame.key = null;
      continue;
    }
    result.scalars.push({ start, end, jsonKind });
    if (frame?.expectKey) {
      frame.key = decoded;
      frame.expectKey = false;
      continue;
    }
    const key = frame?.key;
    if (frame) frame.key = null;
    if (!key || decoded.length === 0) continue;
    const finding = fieldFinding(key, text, start, end, jsonKind);
    if (!finding) {
      const fields = objects.get(frame!);
      const field = { key, start, end, decoded, jsonKind };
      if (fields) fields.push(field);
      else objects.set(frame!, [field]);
      continue;
    }
    result.findings.push(finding);
    if (jsonKind === "json-number") result.numericTypeChanges++;
  }
  for (const fields of objects.values()) {
    check();
    for (const finding of namedFindings(text, fields)) {
      result.findings.push(finding);
      if ("jsonKind" in finding && finding.jsonKind === "json-number") result.numericTypeChanges++;
    }
  }
}

// A valid JSON object opens with `{}` or `{"`; a valid JSON array opens with
// `]`, `"`, `{`, nested `[`, a JSON number, or true/false/null followed by `,`
// or `]`. Logs (`[2026-...]`), INI/TOML (`[Unit]`, `[[servers]]`) and code
// blocks (`{ const x }`) fail here so large non-JSON never hits the ceiling.
function looksLikeJsonStart(trimmed: string, check: () => void): boolean {
  let i = 0;
  if (trimmed[0] === "{") {
    i = 1;
    while (i < trimmed.length && /\s/.test(trimmed[i]!)) {
      if ((i & 0x3ff) === 0) check();
      i++;
    }
    return trimmed[i] === '"' || trimmed[i] === "}";
  }
  while (i < trimmed.length && (trimmed[i] === "[" || /\s/.test(trimmed[i]!))) {
    if ((i & 0x3ff) === 0) check();
    i++;
  }
  const ch = trimmed[i];
  if (ch === "{" || ch === '"' || ch === "]") return true;
  return /^(?:-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)(?:\s*[,\]])/.test(
    trimmed.slice(i, i + 64),
  );
}

export function inspectDocument(text: string, check = assertScanBudget): DocumentScan {
  const result: DocumentScan = { status: "text", findings: [], scalars: [], numericTypeChanges: 0 };
  try {
    check();
    const trimmed = text.trimStart();
    if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return result;
    if (!looksLikeJsonStart(trimmed, check)) return { ...result, status: "malformed" };
    if (text.length > STRUCTURED_MAX_CHARS) return { ...result, status: "incomplete" };
    try {
      JSON.parse(text);
    } catch {
      return { ...result, status: "malformed" };
    }
    check();
    result.status = "json";
    walkJson(text, result, check);
    check();
    return result;
  } catch {
    return { status: "incomplete", findings: [], scalars: [], numericTypeChanges: 0 };
  }
}
export function structuredEdits(text: string): LocatedFinding[] {
  return inspectDocument(text).findings;
}

// Single-line assignments only. Quoted values may contain spaces and escaped
// quotes. Multiline YAML/TOML and interpolation semantics remain unsupported.
export function assignmentEdits(text: string, check = assertScanBudget): LocatedFinding[] {
  const findings: LocatedFinding[] = [];
  const re = new RegExp(
    String.raw`^\s*([A-Za-z][A-Za-z0-9_-]*)\s*[:=]\s*(?:"((?:\\.|[^"\\])*)"|'((?:\\.|` +
      "[^'\\\\])*)'|([^\\s\"'`#;]+))\\s*(?:[#;].*)?$",
    "d",
  );
  let offset = 0;
  while (offset < text.length) {
    check();
    const nl = text.indexOf("\n", offset),
      end = nl < 0 ? text.length : nl;
    if (end - offset > ASSIGNMENT_LINE_MAX_CHARS) {
      const prefix = /^\s*([A-Za-z][A-Za-z0-9_-]*)\s*[:=]/.exec(text.slice(offset, end));
      check();
      if (
        prefix &&
        (SECRET_LABELS.has(normalize(prefix[1]!)) || PII_LABELS.has(normalize(prefix[1]!)))
      )
        throw new Error("incomplete assignment scan");
      offset = end + 1;
      continue;
    }
    const m = re.exec(text.slice(offset, end));
    check();
    if (m) {
      const label = normalize(m[1]!);
      const category: Category | null = SECRET_LABELS.has(label)
        ? "secret"
        : PII_LABELS.has(label)
          ? "pii"
          : null;
      const group = m[2] !== undefined ? 2 : m[3] !== undefined ? 3 : 4;
      const val = m[group]!;
      const empty =
        (group === 4 &&
          (/^(?:null|true|false)$/.test(val) ||
            isReferencePath(val) ||
            isCodeAnnotation(val, m[0].slice(m.indices![4]![1] - m.index)))) ||
        REFERENCE_ONLY.test(val);
      if (category && val.length && !empty) {
        const [start, stop] = m.indices![group]!;
        findings.push({
          ruleId: `structured-${category}-field`,
          description: "Sensitive assignment",
          category,
          matchRedacted: "****",
          secretValue: val,
          score: 1,
          start: offset + start,
          end: offset + stop,
        });
      }
    }
    offset = end + 1;
  }
  return findings;
}
