// Ithildin's engine: detection, redaction, stand-ins, and tool guards,
// with no agent attached. The proxy (../proxy) is its front end: it redacts
// provider request bodies, and swaps stand-ins back in the replies, for any
// agent whose base URL points at it. No agent runs engine code itself. The
// engine's test suites were written for an earlier front end, a Pi extension
// (see ../proxy/bench/hooks.ts).
//
// lib/{rules,inspector}.ts are vendored from upstream coo-quack/sensitive-canary
// 9111ed20841d1ffefd86092dcb8b52ba082d973a (MIT, see lib/LICENSE). Local code
// adds provider and entropy rules, allow-tag policy, stand-ins, and cookie
// handling. See each file for refresh instructions.
//
// Secret replacements are stable, random, format-preserving strings. PII
// replacements are stable stand-ins from reserved namespaces (see
// lib/aliases.ts) that keep roles and relationships; `aliases: "tokens"`
// restores `__ITHILDIN_HOST_1__`. This scanner is a defense in depth, not a
// confidentiality boundary.

import { createHash, randomBytes } from "node:crypto";
import { readdirSync, readFileSync, realpathSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import {
  type LocatedFinding,
  mergeRanges,
  scanWindows,
  SCAN_WINDOW_OVERLAP,
  assertScanBudget,
  clearWindowCache,
  exportWindowCache,
  importWindowCache,
  windowCacheRevision,
  aliasStyle,
  ruleAliasLabel,
  ruleGeneralization,
  inventoryStandInValue,
  isPromptOnlyRule,
  GENERALIZE_PATH,
  isCodePath,
  isProgramName,
  rulesRevision,
} from "./lib/rules.ts";
import { AliasBook, aliasKeyPath, isAliasValue, SESSION_KEY_SUFFIX } from "./lib/aliases.ts";
import { assert } from "./lib/assert.ts";
import { isCodeReference, isUnitName } from "./lib/misreads.ts";
import { FIRST_NAMES } from "./lib/first-names.ts";
import {
  configFile,
  configHome,
  NAME,
  sessionFile as sessionPath,
  setting,
  stateDir,
} from "./lib/names.ts";
import { planRedaction } from "./lib/redaction-spans.ts";
import { redactCopies, redactEncoded } from "./lib/encoded.ts";
import { recordActivity, reportActivity, type ActivityEvent } from "./lib/activity.ts";
import { auditing, reportRedaction } from "./lib/redaction-audit.ts";
import { assignmentEdits, inspectDocument } from "./lib/structured-text.ts";
import { tableEdits } from "./lib/table-text.ts";
import { labelEdits, listEdits } from "./lib/label-text.ts";
import {
  applyAllowTags,
  dedupeFindings,
  type Message,
  resolveTagPriority,
  userTypedText,
} from "./lib/inspector.ts";
import { commandSendsCookies, redactCookieHeaders, redactCookieValue } from "./lib/cookies.ts";
import { isImagePayload, isPayloadMediaType } from "./lib/image-payload.ts";
import { Recall } from "./lib/recall.ts";
import { isSecretFile } from "./lib/secret-files.ts";
import { withoutShellData } from "./lib/shell-data.ts";

// Larger strings are not scanned: they are withheld whole, behind a marker.
export const MAX_SCAN_BYTES = 2_000_000;

// Bounded memo so the context handler does not re-scan the whole transcript on
// every API call. Keyed by exact text.
const SCAN_CACHE = new Map<
  string,
  { findings: LocatedFinding[]; trips: Array<{ start: number; end: number }> }
>();
// Budget the memo by bytes, not entries: 512 × 2 MB keys is a gigabyte of RAM.
const SCAN_CACHE_MAX_BYTES = 32_000_000;
let scanCacheMaxBytes = SCAN_CACHE_MAX_BYTES;
let scanCacheBytes = 0;

function cachedScan(text: string): {
  findings: LocatedFinding[];
  trips: Array<{ start: number; end: number }>;
} {
  const hit = SCAN_CACHE.get(text);
  if (hit) return hit;
  const found = scanWindows(text);
  // A trip belongs to the hook envelope, not the text: caching it would make
  // one exhausted payload scan poison every later scan of the same string. A
  // tool call's arguments JSON is replayed inside the next provider payload,
  // so a tripped replay would later block the benign repeat call as a secret.
  if (found.trips.length > 0) return found;
  const cost = text.length * 2; // UTF-16 code units × 2 bytes
  if (cost <= scanCacheMaxBytes) {
    while (scanCacheBytes + cost > scanCacheMaxBytes) {
      const oldest = SCAN_CACHE.keys().next().value;
      if (oldest === undefined) break;
      SCAN_CACHE.delete(oldest);
      scanCacheBytes -= oldest.length * 2;
    }
    SCAN_CACHE.set(text, found);
    scanCacheBytes += cost;
    assert(scanCacheBytes <= scanCacheMaxBytes, "scan cache within its bound");
  }
  return found;
}

// Whether a text would be answered from the memo, so a caller that scans
// ahead on another thread can skip it.
export function scanCached(text: string): boolean {
  return SCAN_CACHE.has(text);
}

const SYNTHETIC_VALUES = new Map<string, string>();
const SYNTHETIC_OUTPUTS = new Set<string>();
// Real secret values replaced by syntheticValue/secretToken, so redactCopies
// and spellsMasked catch encoded/spelled copies of secrets as well as PII.
const SECRET_ORIGINALS = new Set<string>();
let secretValuesMemo: readonly string[] | undefined;
const SYNTHETIC_VALUES_MAX_BYTES = 8_000_000;
let syntheticValuesMaxBytes = SYNTHETIC_VALUES_MAX_BYTES;
let syntheticValuesBytes = 0;
const TOKEN_COUNTERS = new Map<string, number>();
// The changed words of a secret's stand-in, each its own output: a model
// quotes a URL's password alone, before an @ and a host, and a user or email
// rule would mask that again, so the harness got the stand-in back. Kept and
// evicted with the value they came from; counted, as two values can share one.
const SYNTHETIC_PIECES = new Map<string, number>();
const PIECES_OF = new Map<string, string[]>();
const SYNTHETIC_PIECE_MIN = 6;

function piecesOf(value: string[], synthetic: string[]): string[] {
  const pieces: string[] = [];
  let start = 0;
  for (let i = 0; i <= synthetic.length; i++) {
    if (i < synthetic.length && /[\p{L}\p{N}]/u.test(synthetic[i]!)) continue;
    const piece = synthetic.slice(start, i).join("");
    if (i - start >= SYNTHETIC_PIECE_MIN && piece !== value.slice(start, i).join(""))
      pieces.push(piece);
    start = i + 1;
  }
  return pieces;
}

function piecesBytes(pieces: string[]): number {
  return pieces.reduce((sum, piece) => sum + piece.length * 2, 0);
}

// Callers return the cached synthetic on a hit, so a value is never stored twice.
function storeSynthetic(
  value: string,
  synthetic: string,
  pieces: string[] = [],
  secret = false,
): void {
  assert(!SYNTHETIC_VALUES.has(value), "synthetic value stored once");
  const cost = (value.length + synthetic.length) * 2 + piecesBytes(pieces);
  if (cost > syntheticValuesMaxBytes) return;
  while (syntheticValuesBytes + cost > syntheticValuesMaxBytes && SYNTHETIC_VALUES.size > 0) {
    const oldest = SYNTHETIC_VALUES.keys().next().value;
    if (oldest === undefined) break;
    const oldValue = SYNTHETIC_VALUES.get(oldest);
    SYNTHETIC_VALUES.delete(oldest);
    if (SECRET_ORIGINALS.delete(oldest)) secretValuesMemo = undefined;
    if (oldValue !== undefined) SYNTHETIC_OUTPUTS.delete(oldValue);
    const oldPieces = PIECES_OF.get(oldest) ?? [];
    PIECES_OF.delete(oldest);
    for (const piece of oldPieces) {
      const count = SYNTHETIC_PIECES.get(piece) ?? 1;
      if (count > 1) SYNTHETIC_PIECES.set(piece, count - 1);
      else SYNTHETIC_PIECES.delete(piece);
    }
    syntheticValuesBytes -= (oldest.length + (oldValue?.length ?? 0)) * 2 + piecesBytes(oldPieces);
  }
  SYNTHETIC_VALUES.set(value, synthetic);
  SYNTHETIC_OUTPUTS.add(synthetic);
  if (secret) {
    SECRET_ORIGINALS.add(value);
    secretValuesMemo = undefined;
  }
  if (pieces.length > 0) {
    PIECES_OF.set(value, pieces);
    for (const piece of pieces) SYNTHETIC_PIECES.set(piece, (SYNTHETIC_PIECES.get(piece) ?? 0) + 1);
  }
  syntheticValuesBytes += cost;
  assert(syntheticValuesBytes <= syntheticValuesMaxBytes, "synthetic values within their bound");
}

// Distinct real secret values masked this session, memoized by reference for
// copyIndex in lib/encoded.ts. Used only locally; never sent anywhere.
export function secretValues(): readonly string[] {
  secretValuesMemo ??= [...SECRET_ORIGINALS];
  return secretValuesMemo;
}

// PII placeholders are obviously fake (`__ITHILDIN_HOST_1__`), never
// realistic: realistic fakes get mistaken for real paths and identifiers.
// The tag leaks only the value type, and numbering is stable per process
// so repeated values keep their identity. Secrets keep realistic
// shape-preserving synthesis.
function tokenTagFor(ruleId: string): string {
  if (/ip/i.test(ruleId)) return "IP";
  if (/host/i.test(ruleId)) return "HOST";
  if (/user|login|owner/i.test(ruleId)) return "USER";
  if (/email/i.test(ruleId)) return "EMAIL";
  return "PII";
}

function syntheticToken(ruleId: string, value: string): string {
  const cached = SYNTHETIC_VALUES.get(value);
  if (cached !== undefined) return cached;
  const tag = tokenTagFor(ruleId);
  const n = (TOKEN_COUNTERS.get(tag) ?? 0) + 1;
  TOKEN_COUNTERS.set(tag, n);
  const synthetic = `__ITHILDIN_${tag}_${n}__`;
  storeSynthetic(value, synthetic);
  return synthetic;
}

// Keyed rather than counted, like the rest of a secret's stand-in, so it is
// the same after a restart.
function secretToken(value: string): string {
  const synthetic = `__ITHILDIN_SECRET_${aliases().secretTag(value)}__`;
  storeSynthetic(value, synthetic, [], true);
  return synthetic;
}

// Keyed by the alias key, so repeated values keep their identity across
// restarts and the model can still follow references. Character classes and separators survive,
// preserving JSON, URLs, IP-shaped values, and quoted configuration syntax.
export function syntheticValue(value: string): string {
  const cached = SYNTHETIC_VALUES.get(value);
  if (cached !== undefined) return cached;

  const chars = Array.from(value);
  const entropy = aliases().secretBytes(value, Math.max(chars.length, 1));
  const synthetic = chars
    .map((char, index) => {
      const byte = entropy[index] ?? 0;
      if (/\p{N}/u.test(char)) return String(byte % 10);
      if (/\p{Lu}/u.test(char)) {
        return String.fromCharCode(65 + (byte % 26));
      }
      if (/\p{L}/u.test(char)) {
        return String.fromCharCode(97 + (byte % 26));
      }
      return char;
    })
    .join("");
  // Punctuation-only credentials (or random short-value collisions) must not
  // pass through unchanged merely to preserve their shape.
  if (synthetic === value) return secretToken(value);
  storeSynthetic(value, synthetic, piecesOf(chars, Array.from(synthetic)), true);
  return synthetic;
}

// One book per process. The key loads lazily so importing the module (bench,
// tests) never touches the key file until a PII value needs a stand-in.
let aliasBook: AliasBook | undefined;
export function aliases(): AliasBook {
  // Before the proxy installs its book (bench, tests): a key that lives only
  // in this process.
  aliasBook ??= new AliasBook(randomBytes(32));
  return aliasBook;
}

// The proxy is one long-lived process serving every session, so it
// installs a book on its one persistent key.
export function setAliasBook(book: AliasBook): void {
  aliasBook = book;
  bookRevision++;
}

// Bumped with a new alias book: a kept redaction (redactText) holds stand-ins
// from the old one.
let bookRevision = 0;

// PII replacement. Stand-ins keep role, shape, and relationships and stay
// stable across sessions; `aliases: "tokens"` restores the numbered
// __ITHILDIN_*__ placeholders.
function piiReplacement(ruleId: string, rawValue: string): string {
  const value = inventoryStandInValue(ruleId, rawValue);
  const general = ruleGeneralization(ruleId);
  if (general !== undefined) return `⟦${general}⟧`;
  if (aliasStyle() === "tokens") return syntheticToken(ruleId, value);
  return aliases().standIn(ruleId, value, ruleAliasLabel(ruleId));
}

export function isSyntheticValue(value: string): boolean {
  if (
    SYNTHETIC_OUTPUTS.has(value) ||
    SYNTHETIC_PIECES.has(value) ||
    aliasBook?.isStandIn(value) === true ||
    isAliasValue(value)
  )
    return true;
  // Two outputs joined as an address: a password's stand-in at a host's.
  const at = value.lastIndexOf("@");
  return at > 0 && isSyntheticValue(value.slice(0, at)) && isSyntheticValue(value.slice(at + 1));
}
// Provider payload fields carrying authenticated ciphertext must remain byte-for-byte
// unchanged. Redacting one character invalidates Codex reasoning and compaction
// records, so verification fails before the provider can answer.
const OPAQUE_PROVIDER_FIELDS: Record<string, true> = {
  encrypted_content: true,
  encryptedContent: true,
  // Gemini's signed thinking, which the provider checks on the next turn.
  thoughtSignature: true,
  thought_signature: true,
};
// Responses wire enums are never free text. When the shared scan budget is
// exhausted, fail-closed omission rewrites e.g. include[0] into
// "[ithildin: omitted ...]", and the provider rejects the call
// (400 include[0]: unknown variant). Pass these control keys through so a
// starved budget cannot corrupt the call. Content fields (input text,
// instructions, tool arguments, data/url, etc.) remain scanned.
// Chat Completions compat adapters send the same class of enum as
// reasoning_effort (422 unknown variant).
//
// Request-level settings, passed whole only at the top of the body.
const PROTOCOL_TOP_FIELDS: Record<string, true> = {
  include: true,
  reasoning: true,
  service_tier: true,
  serviceTier: true,
  reasoning_effort: true,
  reasoningEffort: true,
  tool_choice: true,
  toolChoice: true,
};
// Block and message tags, at any depth, but only while they hold an enum: a
// tool result's JSON {"summary": "<an email>"} is content under the same key.
const PROTOCOL_ENUM_FIELDS: Record<string, true> = {
  type: true,
  role: true,
  effort: true,
  summary: true,
};
// "input_text", "json_object", "web_search_20250305", "reasoning.encrypted_content".
const PROTOCOL_ENUM = /^[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)*$/;

function isProtocolEnum(value: unknown): boolean {
  if (typeof value === "string") return PROTOCOL_ENUM.test(value);
  // JSON Schema: "type": ["string", "null"].
  return Array.isArray(value) && value.length > 0 && value.every(isProtocolEnum);
}

// Inside what a tool took or gave back (Anthropic tool_use input, Responses
// call output and arguments, Gemini functionCall args and functionResponse
// response) every key is the tool's, not the protocol's.
const TOOL_PAYLOAD_KEYS = new Set(["input", "output", "arguments"]);
const GEMINI_TOOL_KEYS = new Set(["args", "response"]);

function inToolPayload(location: readonly (string | number)[]): boolean {
  if (location[0] === "messages" || location[0] === "input")
    return location
      .slice(1, -1)
      .some((part) => typeof part === "string" && TOOL_PAYLOAD_KEYS.has(part));
  if (location[0] === "contents")
    return location
      .slice(1, -1)
      .some((part) => typeof part === "string" && GEMINI_TOOL_KEYS.has(part));
  return false;
}

// Object keys inside tool outputs or nested inside tool arguments hold data
// (maps keyed by email, hostname, or token), unlike protocol fields and
// top-level tool parameter names.
function shouldRedactKeys(
  location: readonly (string | number)[],
  providerPayload: boolean,
): boolean {
  if (!providerPayload) return false;
  if (location[0] === "messages" || location[0] === "input") {
    const idx = location.findIndex(
      (part, i) => i > 0 && typeof part === "string" && TOOL_PAYLOAD_KEYS.has(part),
    );
    return idx >= 0 && (location[idx] === "output" || idx < location.length - 1);
  }
  if (location[0] === "contents") {
    const idx = location.findIndex(
      (part, i) => i > 0 && typeof part === "string" && GEMINI_TOOL_KEYS.has(part),
    );
    return idx >= 0 && (location[idx] === "response" || idx < location.length - 1);
  }
  return false;
}

function isOpaqueProviderField(
  key: string,
  parent: Record<string, unknown> | undefined,
  location: readonly (string | number)[],
  providerPayload: boolean,
): boolean {
  if (OPAQUE_PROVIDER_FIELDS[key] !== true || inToolPayload(location)) return false;
  if (key === "encrypted_content" || key === "encryptedContent") {
    const type = parent?.type;
    if (
      type === "reasoning" ||
      type === "compaction" ||
      (typeof type === "string" && type.startsWith("reasoning."))
    )
      return true;
    return location.includes("reasoning_details") || (!providerPayload && location.length <= 2);
  }
  return !providerPayload || location[0] === "contents" || location[0] === "candidates";
}

function isProtocolControl(
  key: string,
  value: unknown,
  parent: Record<string, unknown> | undefined,
  location: readonly (string | number)[],
): boolean {
  if (PROTOCOL_TOP_FIELDS[key] === true) return location.length === 1;
  // Responses reasoning items carry the provider's own summary, beside the
  // signed encrypted_content.
  if (key === "summary" && location.length === 3 && location[0] === "input")
    return parent?.type === "reasoning";
  return PROTOCOL_ENUM_FIELDS[key] === true && isProtocolEnum(value) && !inToolPayload(location);
}

// Tests lower the byte budgets to reach eviction; no argument restores them.
export function setCacheBudgets(budgets: { scan?: number; synthetic?: number } = {}): void {
  clearCaches();
  scanCacheMaxBytes = budgets.scan ?? SCAN_CACHE_MAX_BYTES;
  syntheticValuesMaxBytes = budgets.synthetic ?? SYNTHETIC_VALUES_MAX_BYTES;
}

export function clearCaches(): void {
  SCAN_CACHE.clear();
  scanCacheBytes = 0;
  SYNTHETIC_VALUES.clear();
  SYNTHETIC_OUTPUTS.clear();
  SECRET_ORIGINALS.clear();
  secretValuesMemo = undefined;
  combinedCopyMemo = undefined;
  SYNTHETIC_PIECES.clear();
  PIECES_OF.clear();
  syntheticValuesBytes = 0;
  TOKEN_COUNTERS.clear();
  clearWindowCache();
  lastScanCacheRevision = -1;
  aliasBook?.clear();
  SWAPPED.clear();
  COMPLETE.clear();
  completeBytes = 0;
  SWAPPED_SINCE.clear();
  TEXT_SEEN.clear();
  swapGeneration = 0;
  seenChanged = false;
  learned = false;
  recall = undefined;
}

// Distinct values found while collectValues runs, for ithildin's badge
// counts. In memory for one call only; the values never leave it.
let valueSink: Set<string> | undefined;

export function collectValues<T>(work: () => T): { result: T; values: number } {
  const previous = valueSink;
  const sink = new Set<string>();
  valueSink = sink;
  try {
    return { result: work(), values: sink.size };
  } finally {
    valueSink = previous;
  }
}

// Overlapping findings (one address matched as an email and as user@host)
// are one value: their merged span's text is what gets counted.
function collectSpans(text: string, findings: Array<{ start: number; end: number }>): void {
  if (!valueSink && !spanLog) return;
  for (const range of mergeRanges(findings.map(({ start, end }) => ({ start, end })))) {
    const value = text.slice(range.start, range.end);
    valueSink?.add(value);
    spanLog?.push(value);
  }
}

// The values collectSpans gave while redactText ran, kept with its result so a
// reuse gives the sink the same.
let spanLog: string[] | undefined;

// Completed scan windows next to the session, value-free by construction (see
// exportWindowCache). A resumed session reuses the windows a previous process
// finished instead of re-paying them on every request.
let lastScanCacheRevision = -1;

export function loadScanCache(sessionFile: string | undefined): void {
  if (!sessionFile) return;
  try {
    importWindowCache(
      JSON.parse(readFileSync(sessionPath(sessionFile, "scan-cache.json"), "utf-8")),
    );
  } catch {
    // Absent or unreadable: the next scan is cold, nothing to report.
  }
}

export function flushScanCache(sessionFile: string | undefined): void {
  if (!sessionFile) return;
  const revision = windowCacheRevision();
  if (revision === lastScanCacheRevision) return;
  const snapshot = exportWindowCache();
  if (snapshot.entries.length === 0) return;
  try {
    writeFileSync(sessionPath(sessionFile, "scan-cache.json"), `${JSON.stringify(snapshot)}\n`, {
      mode: 0o600,
    });
    lastScanCacheRevision = revision;
  } catch {
    // A cache loss must not break the agent.
  }
}

// Set while user-typed text is scanned (context ingress, persisting a user
// message). Prompt-scoped generalize rules apply only then. The scans are
// synchronous, so a plain flag cannot leak into another scan.
let scanningUserText = false;

export function asUserText<T>(scan: () => T): T {
  const outer = scanningUserText;
  scanningUserText = true;
  try {
    return scan();
  } finally {
    scanningUserText = outer;
  }
}

// An edit one pass made, in the coordinates of that pass's input.
type PassEdit = { start: number; end: number; replacementLength: number };
type Range = { start: number; end: number };

// Maps an offset in a pass's output back to its input. An offset inside a
// replacement lands on the replaced range's start (or its end, for `end`).
function projectThrough(edits: PassEdit[], at: number, end: boolean): number {
  let delta = 0;
  for (const edit of edits) {
    const left = edit.start + delta,
      right = left + edit.replacementLength;
    if (at < left || (at === left && !end)) break;
    if (at < right || (at === right && end)) return end ? edit.end : edit.start;
    delta += edit.replacementLength - (edit.end - edit.start);
  }
  return at - delta;
}

// Each pass records edits in the coordinates of its own input; ranges map
// back through the passes in reverse (`passes` is latest first).
function toOriginal(passes: PassEdit[][], range: Range): Range {
  assert(0 <= range.start && range.start <= range.end, "range ordered");
  const start = passes.reduce((at, edits) => projectThrough(edits, at, false), range.start);
  const end = passes.reduce((at, edits) => projectThrough(edits, at, true), range.end);
  // Projection is monotone: an ordered range stays ordered.
  assert(0 <= start && start <= end, "projected range ordered");
  return { start, end };
}

type PrePassed = {
  text: string;
  hits: number;
  encoded: PassEdit[];
  rot13: PassEdit[];
  cookies: PassEdit[];
};

let combinedCopyMemo:
  { pii: readonly string[]; secrets: readonly string[]; both: readonly string[] } | undefined;

function copyValues(allowTags: Set<string>): readonly string[] {
  const wantPii = !allowTags.has("pii");
  const wantSecrets = !allowTags.has("secret");
  if (!wantPii && !wantSecrets) return [];
  const pii = wantPii ? aliases().values() : [];
  const secrets = wantSecrets ? secretValues() : [];
  if (!secrets.length) return pii;
  if (!pii.length) return secrets;
  if (combinedCopyMemo?.pii === pii && combinedCopyMemo.secrets === secrets)
    return combinedCopyMemo.both;
  const both = [...pii, ...secrets];
  combinedCopyMemo = { pii, secrets, both };
  return both;
}

// Encoded payloads, rot13 copies of masked values, then Cookie headers,
// redacted ahead of the main scan.
function redactPrePasses(text: string, allowTags: Set<string>): PrePassed {
  const out: PrePassed = { text, hits: 0, encoded: [], rot13: [], cookies: [] };
  if (!allowTags.has("all")) {
    const encoded = redactEncoded(
      out.text,
      (decoded) =>
        scanWindows(decoded).findings.filter(
          (f) =>
            !isSyntheticValue(f.secretValue) && (scanningUserText || !isPromptOnlyRule(f.ruleId)),
        ),
      (category) => allowTags.has(category),
      (start, end, replacementLength) => out.encoded.push({ start, end, replacementLength }),
    );
    out.text = encoded.text;
    out.hits += encoded.hits;
    const rotated = redactCopies(out.text, copyValues(allowTags), (start, end, replacementLength) =>
      out.rot13.push({ start, end, replacementLength }),
    );
    out.text = rotated.text;
    out.hits += rotated.hits;
  }
  if (!allowTags.has("secret")) {
    const cookies = redactCookieHeaders(
      out.text,
      syntheticValue,
      isSyntheticValue,
      (start, end, replacementLength) => out.cookies.push({ start, end, replacementLength }),
    );
    out.text = cookies.text;
    out.hits += cookies.hits;
  }
  return out;
}

// The whole text withheld, when a scan cannot vouch for any of it.
function omittedText(text: string, sourceLength: number, hits: number) {
  withheldChars += sourceLength;
  reportRedaction({
    sourceLength,
    detections: [],
    replacements: [],
    omissions: [{ start: 0, end: sourceLength }],
    coordinateSystem: "original",
  });
  return {
    text:
      `[ithildin: omitted ${text.length} chars (scan budget exceeded or incomplete ` +
      `document inspection)]`,
    hits: hits + 1,
  };
}

// A string past MAX_SCAN_BYTES, withheld whole and said so. It used to be
// replaced by a synthetic value of the same length, which read to the model
// as the file's content and was nowhere marked or logged.
function tooLongToScan(value: string): { value: string; hits: number } {
  reportActivity({ type: "withheld", chars: value.length });
  reportRedaction({
    sourceLength: value.length,
    detections: [],
    replacements: [],
    omissions: [{ start: 0, end: value.length }],
    coordinateSystem: "original",
  });
  process.stderr.write(
    `ithildin: omitted a ${value.length}-char string, over the ${MAX_SCAN_BYTES}-char scan limit\n`,
  );
  return {
    value: `[ithildin: omitted ${value.length} chars (over the ${MAX_SCAN_BYTES}-char scan limit)]`,
    hits: 1,
  };
}

// A JSON number is replaced as one, so the document still parses.
function asScalars(
  findings: LocatedFinding[],
  { scalars }: ReturnType<typeof inspectDocument>,
): LocatedFinding[] {
  const numbers = new Set(scalars.filter((s) => s.jsonKind === "json-number").map((s) => s.start));
  return findings.map((f) => (numbers.has(f.start) ? { ...f, jsonKind: "json-number" } : f));
}

// Structured document and assignment findings; throws on a JSON value that
// does not parse, which the caller treats as an incomplete inspection.
function documentFindings(
  text: string,
  document: ReturnType<typeof inspectDocument>,
  allowTags: Set<string>,
): LocatedFinding[] {
  if (allowTags.has("all")) return [];
  const found = [
    ...document.findings,
    ...(document.status === "json"
      ? asScalars(listEdits(text, assertScanBudget), document)
      : [...assignmentEdits(text), ...tableEdits(text), ...labelEdits(text, assertScanBudget)]),
  ];
  return found.filter(
    (f) =>
      !isSyntheticValue(f.secretValue) &&
      !isSyntheticValue(f.secretValue.startsWith('"') ? JSON.parse(f.secretValue) : f.secretValue),
  );
}

function replacementFor(finding: LocatedFinding): string {
  const standIn = chooseReplacement(finding);
  reportActivity({
    type: "masked",
    ruleId: finding.ruleId,
    category: finding.category,
    value: finding.secretValue,
    standIn,
  });
  return standIn;
}

function chooseReplacement(finding: LocatedFinding): string {
  if ((finding as { jsonKind?: string }).jsonKind || finding.ruleId.startsWith("structured-"))
    return structuredReplacement(finding);
  if (finding.category === "pii") return piiReplacement(finding.ruleId, finding.secretValue);
  return syntheticValue(finding.secretValue);
}

function reportPlanned(
  sourceLength: number,
  pre: PrePassed,
  findings: Range[],
  edits: Array<Range & { replacement: string }>,
): void {
  const passes = [pre.cookies, pre.rot13, pre.encoded];
  const passEdits = [
    ...pre.encoded.map(({ start, end }) => ({ start, end })),
    ...pre.rot13.map((edit) => toOriginal([pre.rot13, pre.encoded], edit)),
    ...pre.cookies.map((edit) => toOriginal(passes, { start: edit.start, end: edit.end })),
  ];
  const omitted = (e: { replacement: string }) => e.replacement.startsWith("[ithildin: omitted");
  reportRedaction({
    sourceLength,
    detections: [...passEdits, ...findings.map((f) => toOriginal(passes, f))],
    replacements: [
      ...passEdits,
      ...edits.filter((e) => !omitted(e)).map((e) => toOriginal(passes, e)),
    ],
    omissions: edits.filter(omitted).map((e) => toOriginal(passes, e)),
    coordinateSystem: "original",
  });
}

// Personal data under three characters identifies no one, and its stand-in
// swaps back in every later tool call: one learned letter rewrote each `%v`
// and `-v` the model wrote. Secrets keep any length.
function tooShortForPii(finding: LocatedFinding): boolean {
  return finding.category === "pii" && [...finding.secretValue].length < 3;
}

// Each text's last redaction: by its allow tags and whether the user typed it
// (prompt-only rules run on that alone), under the rules and alias book it was
// made with. A complete one is given again rather than redone: an old text's
// bytes do not change as values are learned (swappedFindings), so a full scan
// gives the same, and the same events and values with it. Redone, a 1.9 MB
// tool output cost half a second on every later request, looking again for
// encoded copies of 20,000 found values and minting their stand-ins
// (proxy/sim). A request whose scan runs out of time gets the last answer
// too, a partly withheld one included, which is what the provider already had:
// without that, a text sent whole was withheld on a request scanned short of
// time and whole again on the next, and a starved retry withheld other parts
// than the try before, a cache write each time (ITHILDIN_SIM_STARVE). A partly
// withheld answer is not given to a full scan, which replaces it.
interface Kept {
  text: string;
  hits: number;
  withheld: number;
  revision: string;
  events: ActivityEvent[];
  values: string[];
}
const COMPLETE = new Map<string, Kept>();
const COMPLETE_MAX_BYTES = 32_000_000;
let completeBytes = 0;

const completeKey = (source: string, allowTags: Set<string>) =>
  `${[...allowTags].sort().join(",")}\0${scanningUserText ? "typed" : ""}\0${source}`;

const revisionNow = () => `${rulesRevision()}:${bookRevision}`;

// What a kept result costs to hold: its text and its key twice over (UTF-16),
// and its events and values, which hold real values.
function costOf(key: string, kept: Kept): number {
  let cost = (key.length + kept.text.length) * 2;
  for (const event of kept.events) cost += 64 + ("value" in event ? event.value.length * 2 : 0);
  for (const value of kept.values) cost += 32 + value.length * 2;
  return cost;
}

function keepComplete(key: string, kept: Kept): void {
  const cost = costOf(key, kept);
  if (cost > COMPLETE_MAX_BYTES) return;
  const old = COMPLETE.get(key);
  if (old) completeBytes -= costOf(key, old);
  COMPLETE.delete(key);
  while (completeBytes + cost > COMPLETE_MAX_BYTES) {
    const [oldest, value] = COMPLETE.entries().next().value!;
    COMPLETE.delete(oldest);
    completeBytes -= costOf(oldest, value);
  }
  COMPLETE.set(key, kept);
  completeBytes += cost;
}

// A kept result given again: its events and values reported as a redo would.
function givenAgain(kept: Kept): { text: string; hits: number } {
  for (const event of kept.events) reportActivity(event);
  for (const value of kept.values) {
    valueSink?.add(value);
    spanLog?.push(value);
  }
  if (kept.withheld > 0) reportActivity({ type: "withheld", chars: kept.withheld });
  return { text: kept.text, hits: kept.hits };
}

export function redactText(
  source: string,
  allowTags: Set<string> = new Set(),
): { text: string; hits: number } {
  // Nothing to scan, so nothing to withhold: a starved request sent a chat
  // turn's empty content as "[ithildin: omitted 0 chars …]", a cache write
  // from that turn on (proxy/sim, ITHILDIN_SIM_STARVE).
  if (source === "") return { text: "", hits: 0 };
  const key = completeKey(source, allowTags);
  const revision = revisionNow();
  const kept = COMPLETE.get(key);
  const current = kept?.revision === revision ? kept : undefined;
  if (current && current.withheld === 0 && !auditing()) return givenAgain(current);
  const outer = { withheld: withheldChars, spans: spanLog };
  withheldChars = 0;
  spanLog = [];
  try {
    const { result: out, events } = recordActivity(() => redactWhole(source, allowTags));
    if (withheldChars === 0) {
      keepComplete(key, { ...out, withheld: 0, revision, events, values: spanLog });
      return out;
    }
    if (current) return givenAgain(current);
    const partial = { ...out, withheld: withheldChars, revision, events: [], values: [] };
    keepComplete(key, partial);
    reportActivity({ type: "withheld", chars: partial.withheld });
    return out;
  } finally {
    withheldChars = outer.withheld;
    if (outer.spans) outer.spans.push(...spanLog);
    spanLog = outer.spans;
  }
}

// What the text being redacted withheld so far, for redactText to report or
// replace (it is set aside around each call, as redaction can nest).
let withheldChars = 0;

// Fullwidth ASCII (U+FF01..U+FF5E) and Mathematical Alphanumeric Symbols
// (U+1D400..U+1D7FF) fold to plain ASCII under NFKC. A shadow scan catches
// secrets disguised in those blocks and maps findings back to UTF-16 spans.
const NFKC_TRICK = /[\uFF01-\uFF5E\u{1D400}-\u{1D7FF}]/u;

function nfkcShadowScan(text: string): { findings: LocatedFinding[]; trips: Range[] } {
  if (!NFKC_TRICK.test(text)) return { findings: [], trips: [] };
  let norm = "";
  const starts: number[] = [];
  const ends: number[] = [];
  let pos = 0;
  for (const ch of text) {
    const next = pos + ch.length;
    const folded = ch.normalize("NFKC");
    for (let i = 0; i < folded.length; i++) {
      starts.push(pos);
      ends.push(next);
    }
    norm += folded;
    pos = next;
  }
  if (norm === text) return { findings: [], trips: [] };
  const scanned = scanWindows(norm);
  const project = (start: number, end: number): Range => ({
    start: starts[start] ?? 0,
    end: ends[Math.max(start, end - 1)] ?? text.length,
  });
  return {
    findings: scanned.findings.map((finding) => {
      const span = project(finding.start, finding.end);
      return { ...finding, ...span, secretValue: text.slice(span.start, span.end) };
    }),
    trips: scanned.trips.map((trip) => project(trip.start, trip.end)),
  };
}

function rememberSecrets(findings: ReadonlyArray<Omit<LocatedFinding, "start" | "end">>): void {
  for (const finding of findings) {
    if (
      finding.category === "secret" &&
      finding.secretValue.length <= 2048 &&
      SECRET_ORIGINALS.size < 10_000 &&
      !SECRET_ORIGINALS.has(finding.secretValue)
    ) {
      SECRET_ORIGINALS.add(finding.secretValue);
      secretValuesMemo = undefined;
    }
  }
}

// A rule can match part of a stand-in (`tag@host` in `name+tag@host`), and
// masking that part made a value no one could swap back. A stand-in holds
// nothing real, so personal data found strictly inside one is not a finding.
function outsideStandIns(text: string): (finding: LocatedFinding) => boolean {
  let spans: Range[] | undefined;
  return (finding) => {
    if (finding.category !== "pii") return true;
    spans ??= aliases().exactSpans(text);
    return !spans.some((span) => span.start <= finding.start && span.end >= finding.end);
  };
}

function redactWhole(source: string, allowTags: Set<string>): { text: string; hits: number } {
  const pre = redactPrePasses(source, allowTags);
  const text = pre.text;
  const { findings: baseRaw, trips: baseTrips } = cachedScan(text);
  const shadow = nfkcShadowScan(text);
  const raw = shadow.findings.length ? [...baseRaw, ...shadow.findings] : baseRaw;
  const trips = shadow.trips.length ? [...baseTrips, ...shadow.trips] : baseTrips;
  const allowed = allowTags.has("all")
    ? []
    : [...raw, ...swappedFindings(text), ...respelledFindings(text, raw)].filter(
        (f) => !isSyntheticValue(f.secretValue) && !tooShortForPii(f),
      );
  // Structured document edits join the same renderer. Filter them by the
  // same allow-tags before planning so an allowed category cannot exempt an
  // overlapping forbidden secret.
  const document = inspectDocument(text);
  if (document.status === "incomplete") return omittedText(text, source.length, pre.hits);
  let extra: LocatedFinding[];
  try {
    extra = documentFindings(text, document, allowTags);
  } catch {
    return omittedText(text, source.length, pre.hits);
  }
  const boilerplate = boilerplateSpans(text);
  const insideBoilerplate = (finding: Range): boolean =>
    boilerplate.some((span) => finding.start >= span.start && finding.end <= span.end);
  const findings = (applyAllowTags([...allowed, ...extra], allowTags) as LocatedFinding[])
    .filter((finding) => !insideBoilerplate(finding))
    .filter((finding) => scanningUserText || !isPromptOnlyRule(finding.ruleId))
    .filter(outsideStandIns(text));
  const uniqueFindings = dedupeFindings(findings);
  rememberSecrets(uniqueFindings);
  collectSpans(text, findings);
  const expandedTrips = mergeRanges(
    trips.map((trip) => ({
      start: Math.max(0, trip.start - SCAN_WINDOW_OVERLAP),
      end: Math.min(text.length, trip.end + SCAN_WINDOW_OVERLAP),
    })),
  );
  const planned = planRedaction({
    text,
    findings,
    trips: expandedTrips,
    scalars: document.scalars,
    checkBudget: assertScanBudget,
    replacementFor,
  });
  if (document.status === "json") {
    try {
      JSON.parse(planned.text);
      assertScanBudget();
    } catch {
      return omittedText(text, source.length, pre.hits);
    }
  }
  reportPlanned(source.length, pre, findings, planned.edits);
  // Everything the plan withheld: the trips' spans, or the whole text when the
  // budget ran out while the edits were planned.
  for (const e of planned.edits)
    if (e.replacement.startsWith("[ithildin: omitted")) withheldChars += e.end - e.start;
  const found = uniqueFindings.length + trips.length;
  return { text: planned.text, hits: pre.hits + found + (planned.text !== text && !found ? 1 : 0) };
}

function structuredReplacement(finding: LocatedFinding): string {
  const kind = (finding as { jsonKind?: string }).jsonKind;
  const value =
    kind === "json-string" ? (JSON.parse(finding.secretValue) as string) : finding.secretValue;
  const synthetic =
    finding.category === "pii" ? piiReplacement(finding.ruleId, value) : syntheticValue(value);
  if (kind === "json-string") return JSON.stringify(synthetic);
  if (kind === "json-number") return JSON.stringify(synthetic);
  return synthetic;
}

function redactCookieField(
  value: string,
  key: string | undefined,
  allowTags: Set<string>,
): { value: string; hits: number } | undefined {
  if (allowTags.has("secret")) return;
  const header = key?.toLowerCase();
  if (header !== "cookie" && header !== "set-cookie") return;
  const cookieResult = redactCookieValue(
    value,
    header === "set-cookie",
    syntheticValue,
    isSyntheticValue,
  );
  const scanned = redactText(cookieResult.text, allowTags);
  return { value: scanned.text, hits: cookieResult.hits + scanned.hits };
}

// Provider-issued chain references must never be rewritten: replaying a
// redacted reasoning id or previous_response_id fails closed at the
// provider (400 invalid reasoning item id). The values are opaque routing
// tokens, not content, so only the exact reference keys pass — never the
// surrounding text. Reasoning-item ids are scoped to their item type so a
// customer `id` field elsewhere in the payload still scans normally.
const CHAIN_REFERENCE_PARENT_TYPES: Record<string, true> = {
  reasoning: true,
  compaction: true,
  function_call: true,
  function_call_output: true,
  // Completions-API call items (assistant tool_calls entries, kimi custom
  // calls) route by the same rules as Responses function calls.
  function: true,
  custom: true,
};

function isChainReference(
  key: string | undefined,
  parent: Record<string, unknown> | undefined,
  location: readonly (string | number)[],
  providerPayload: boolean,
): boolean {
  const at = (...parts: Array<string | null>): boolean =>
    location.length === parts.length &&
    parts.every((part, i) =>
      part === null ? typeof location[i] === "number" : location[i] === part,
    );
  // JSON-Schema `required` entries are string array elements, so they arrive
  // without a key. They must name real properties or the provider 400s.
  // Protect them only inside tool-definition / structured-output schemas.
  if (
    providerPayload &&
    location.length >= 2 &&
    location[location.length - 2] === "required" &&
    (location[0] === "tools" || location[0] === "response_format" || location[0] === "text")
  ) {
    return true;
  }
  if (!parent || !key) return false;
  // Persisted root details can be a provider object without a type tag.
  // Never extend this exception to arbitrary nested records.
  if (!providerPayload)
    return at("id") && ("encrypted_content" in parent || "encryptedContent" in parent);
  if (key === "previous_response_id") return at(key);
  // Tool-definition / structured-output names and the top-level model are
  // wire identifiers with provider-side constraints. A starved budget must
  // not rewrite them (400 invalid name / missing model).
  if (key === "model" && at(key)) return true;
  if (
    key === "name" &&
    (at("tools", null, key) ||
      at("tools", null, "function", key) ||
      at("response_format", "json_schema", key) ||
      at("text", "format", key))
  )
    return true;
  if (at("input", null, key)) {
    if (key === "id")
      return typeof parent.type === "string" && CHAIN_REFERENCE_PARENT_TYPES[parent.type] === true;
    if (key === "call_id")
      return parent.type === "function_call" || parent.type === "function_call_output";
    if (key === "name") return parent.type === "function_call";
  }
  if (key === "tool_call_id") return at("messages", null, key) && parent.role === "tool";
  if (key === "id" && at("messages", null, "tool_calls", null, key)) {
    return parent.type === "function" || parent.type === "custom";
  }
  return (
    key === "name" &&
    (at("messages", null, "tool_calls", null, "function", key) ||
      at("messages", null, "tool_calls", null, "custom", key))
  );
}

export function redactValue(
  value: unknown,
  allowTags: Set<string>,
  key?: string,
  parent?: Record<string, unknown>,
  location: readonly (string | number)[] = [],
  providerPayload = false,
): { value: unknown; hits: number } {
  // Opaque ciphertext must survive everywhere it travels: provider replay
  // and compaction both fail closed on a rewritten blob, so it passes
  // through at any depth. Protocol control enums only need that protection
  // inside the provider payload itself. Persisted details share no wire
  // contract with the provider, so a user-controlled `type`/`role`/`include`
  // key there must scan like any other field. Within the payload they pass
  // only where the protocol puts them (isProtocolControl).
  if (key !== undefined && isOpaqueProviderField(key, parent, location, providerPayload)) {
    return { value, hits: 0 };
  }
  if (providerPayload && key !== undefined && isProtocolControl(key, value, parent, location)) {
    return { value, hits: 0 };
  }
  if (typeof value === "string" && isChainReference(key, parent, location, providerPayload)) {
    return { value, hits: 0 };
  }
  // A list's items have no key of their own; the list's name labels them.
  const label = key ?? location.findLast((part) => typeof part === "string");
  if (typeof value === "string") return redactString(value, allowTags, key, parent, label);
  if (typeof value === "number") return redactNumber(value, allowTags, label);
  if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) return { value, hits: 0 };
  if (typeof value === "object" && value !== null)
    return redactChildren(value, allowTags, location, providerPayload);
  return { value, hits: 0 };
}

function redactString(
  value: string,
  allowTags: Set<string>,
  key: string | undefined,
  parent: Record<string, unknown> | undefined,
  label: string | undefined,
): { value: unknown; hits: number } {
  if (isImagePayload(value, key, parent) || isPayloadMediaType(value, key, parent))
    return { value, hits: 0 };
  if (value.length > MAX_SCAN_BYTES) return tooLongToScan(value);
  const cookieResult = redactCookieField(value, key, allowTags);
  if (cookieResult) return cookieResult;
  const { text, hits } = redactLabeled(value, allowTags, label);
  return { value: text, hits };
}

// Digits and the separators people write between them, nothing else.
const BARE_DIGITS = /^[+(]?\d[\d\s().-]{3,38}$/;
const LABEL_MAX = 64;

// employee_ssn and phoneNumber name what they hold in one word, which the rules
// look for on its own. Only that word is added: with every word, job_id would
// put "job" beside an id.
function labelPrefix(label: string): string {
  const words = label.replace(/([a-z\d])([A-Z])/g, "$1 $2").split(/[\s_.-]+/);
  const noun = words.findLast((word) => word && !/^(?:number|num|nbr|no)$/i.test(word));
  return noun && noun !== label ? `${label} ${noun}: ` : `${label}: `;
}

// Rules for bare digits (an SSN without dashes, a routing number) need a word
// like "ssn" nearby, and a field's value is scanned apart from its name, so
// {"ssn": "…"} went upstream whole where the same text in prose was masked.
// Such a value is scanned again behind its field's name. Only for PII: a
// credential rule would read budget_tokens: 1000000 as a token.
function redactLabeled(
  value: string,
  allowTags: Set<string>,
  label: string | undefined,
): { text: string; hits: number } {
  const plain = redactText(value, allowTags);
  if (plain.hits > 0 || !label || label.length > LABEL_MAX || !BARE_DIGITS.test(value))
    return plain;
  const prefix = labelPrefix(label);
  const { text, hits } = redactText(prefix + value, new Set([...allowTags, "secret"]));
  // Unchanged, or only the name itself was masked: names are redacted elsewhere.
  if (hits === 0 || text.endsWith(value)) return plain;
  // Without the prefix it is the omitted marker, which stands for the value.
  return { text: text.startsWith(prefix) ? text.slice(prefix.length) : text, hits };
}

// Tool arguments and results carry card and phone numbers as JSON numbers as
// often as strings, and a skipped number went upstream whole. The digits are
// scanned as text; a stand-in of digits goes back as a number, so the tool's
// schema still holds, and any other shape stays a string rather than leak the
// value. Below a million nothing is a candidate, which keeps counts and sizes
// off the scanner.
function redactNumber(
  value: number,
  allowTags: Set<string>,
  label: string | undefined,
): { value: unknown; hits: number } {
  if (!Number.isInteger(value) || Math.abs(value) < 1e6 || Math.abs(value) >= 1e21)
    return { value, hits: 0 };
  const { text, hits } = redactLabeled(String(value), allowTags, label);
  if (hits === 0) return { value, hits: 0 };
  const number = /^-?[1-9]\d*$/.test(text) ? Number(text) : NaN;
  return { value: Number.isSafeInteger(number) ? number : text, hits };
}

// No real request nests this deep. Past it the recursion cost seconds (each
// level copies its location) and then overflowed the stack; the subtree is
// withheld instead, like an over-long string. The proxy refuses a body past
// the same depth up front (JSON_DEPTH_MAX); this guards other callers.
const MAX_DEPTH = 256;

function tooDeepToScan(value: object): { value: string; hits: number } {
  process.stderr.write(`ithildin: omitted a value nested over ${MAX_DEPTH} levels deep\n`);
  const kind = Array.isArray(value) ? "array" : "object";
  return { value: `[ithildin: omitted an ${kind} nested over ${MAX_DEPTH} levels deep]`, hits: 1 };
}

// An array or object with every child redacted.
function redactChildren(
  value: object,
  allowTags: Set<string>,
  location: readonly (string | number)[],
  providerPayload: boolean,
): { value: unknown; hits: number } {
  if (location.length >= MAX_DEPTH) return tooDeepToScan(value);
  let hits = 0;
  if (Array.isArray(value)) {
    const out = value.map((item, index) => {
      const result = redactValue(
        item,
        allowTags,
        undefined,
        undefined,
        [...location, index],
        providerPayload,
      );
      hits += result.hits;
      return result.value;
    });
    return { value: out, hits };
  }
  const redactKeys = shouldRedactKeys(location, providerPayload);
  const out = Object.fromEntries(
    Object.entries(value).map(([childKey, item]) => {
      let nextKey = childKey;
      if (redactKeys) {
        const keyResult = redactText(childKey, allowTags);
        nextKey = keyResult.text;
        hits += keyResult.hits;
      }
      const result = redactValue(
        item,
        allowTags,
        childKey,
        value as Record<string, unknown>,
        [...location, childKey],
        providerPayload,
      );
      hits += result.hits;
      return [nextKey, result.value];
    }),
  );
  return { value: out, hits };
}

// Secret-path files may contain low-entropy passwords that pattern matching
// cannot detect. Their values are always synthesized while keys remain useful.

// Shell tokens, keeping quoted spans (and the spaces inside them) whole.
function shellWords(command: string): string[] {
  return command.match(/(?:"[^"\n]*"|'[^'\n]*'|[^\s|;&<>"'])+/g) ?? [];
}

// NAME=value assignments anywhere in the command (f=.env; cat $f). Names the
// command does not set fall back to the process environment, so $KUBECONFIG
// and friends resolve to the file they point at.
function shellAssignments(words: string[]): Map<string, string> {
  const vars = new Map<string, string>();
  for (const word of words) {
    const match = /^([A-Za-z_]\w*)=(.*)$/s.exec(word);
    if (match) vars.set(match[1] ?? "", (match[2] ?? "").replace(/^(["'])(.*)\1$/s, "$2"));
  }
  return vars;
}

function substituteVariables(word: string, vars: Map<string, string>): string {
  return word.replace(
    /\$\{?([A-Za-z_]\w*)\}?/g,
    (whole, name: string) => vars.get(name) ?? process.env[name] ?? whole,
  );
}

// ANSI-C quoting ($'\x2eenv') spells characters as escapes.
function decodeAnsiC(word: string): string {
  return word.replace(/\$'((?:\\.|[^'\\])*)'/g, (_whole, body: string) =>
    body.replace(
      /\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|[0-7]{1,3}|.)/g,
      (_escape, code: string) => {
        if (/^x/i.test(code) || /^u/.test(code))
          return String.fromCharCode(Number.parseInt(code.slice(1), 16));
        if (/^[0-7]/.test(code)) return String.fromCharCode(Number.parseInt(code, 8));
        return ({ n: "\n", t: "\t", r: "\r" } as Record<string, string>)[code] ?? code;
      },
    ),
  );
}

// Brace lists (.e{n,}v, {a,.env}) expand before the command sees a name.
// Bounded: a pathological token stops growing rather than stalling the hook.
// In the work as well as the results: a JSON list is one {a,b} after another,
// and each doubled the time (curl -d with 22 records took 6.6 s).
const MAX_BRACE_WORDS = 64;
const MAX_BRACE_WORK = 262_144;
const BRACE_GROUP = /\{[^{},]*,[^{}]*\}/;
function expandBraces(word: string): string[] {
  const results: string[] = [];
  const todo = [word];
  let work = MAX_BRACE_WORK;
  while (todo.length > 0 && results.length < MAX_BRACE_WORDS && work > 0) {
    const next = todo.pop()!;
    work -= next.length;
    const group = BRACE_GROUP.exec(next);
    if (!group) {
      results.push(next);
      continue;
    }
    const before = next.slice(0, group.index);
    const after = next.slice(group.index + group[0].length);
    const options = group[0].slice(1, -1).split(",").slice(0, MAX_BRACE_WORDS);
    for (const option of options.reverse()) todo.push(`${before}${option}${after}`);
  }
  return results.length > 0 ? results : [word];
}

// Spellings of one shell word that could name a file. Quoting can split a
// name without changing it (.e""nv, .e\nv), and interpreter one-liners name
// files inside string literals (python3 -c "open('.env')").
function wordPathSpellings(word: string): string[] {
  const spellings = [
    word.replace(/^["'`()$@]+|["'`()]+$/g, ""),
    word.replace(/["'\\]/g, "").replace(/^[`()$@]+|[`()]+$/g, ""),
  ];
  for (const literal of word.matchAll(/(["'])([^"'\s]+)\1/g)) spellings.push(literal[2] ?? "");
  return spellings;
}

export function globRegExp(pattern: string): RegExp {
  let source = "";
  for (let i = 0; i < pattern.length; i++) {
    const char = pattern[i] ?? "";
    if (char === "*") source += "[^/]*";
    else if (char === "?") source += "[^/]";
    else if (char === "[") {
      const close = pattern.indexOf("]", i + 1);
      if (close < 0) {
        source += "\\[";
        continue;
      }
      source += `[${pattern
        .slice(i + 1, close)
        .replace(/^!/, "^")
        .replace(/\\/g, "\\\\")}]`;
      i = close;
    } else source += char.replace(/[.+^${}()|\\]/g, "\\$&");
  }
  return new RegExp(`^${source}$`);
}

// An unquoted glob (cat .en?, cat *.key) names no file until bash expands it,
// so expand it the way bash would: against the directory, skipping dotfiles
// unless the pattern itself starts with a dot. Globbed directories are out of
// scope (a literal basename behind them is still checked as written).
function globMatches(word: string, cwd: string): string[] {
  if (/["'\\]/.test(word) || !/[*?[]/.test(word)) return [];
  const slash = word.lastIndexOf("/");
  const dir = slash < 0 ? "" : word.slice(0, slash + 1);
  const base = word.slice(slash + 1);
  if (!base || /[*?[]/.test(dir)) return [];
  let names: string[];
  let matcher: RegExp;
  try {
    names = readdirSync(path.resolve(cwd, expandHomePrefix(dir || ".")));
    matcher = globRegExp(base);
  } catch {
    return []; // Missing directory, or a bracket range bash would reject ([z-a]).
  }
  return names
    .filter((name) => (!name.startsWith(".") || base.startsWith(".")) && matcher.test(name))
    .map((name) => `${dir}${name}`);
}

// Every path a bash command could name after the shell expands it: variables,
// ANSI-C quoting, brace lists, quote removal, string literals, and globs.
// Arbitrary computation (base64, $(...) output, eval of built strings) stays
// out of scope: this is a lexical guard, not a sandbox.
export function commandPathCandidates(command: string, cwd: string): string[] {
  const words = shellWords(command);
  const vars = shellAssignments(words);
  const candidates: string[] = [];
  for (const word of words) {
    const value = /^[A-Za-z_]\w*=/.test(word) ? word.slice(word.indexOf("=") + 1) : word;
    for (const expanded of expandBraces(decodeAnsiC(substituteVariables(value, vars)))) {
      candidates.push(...wordPathSpellings(expanded), ...globMatches(expanded, cwd));
    }
  }
  return candidates;
}

// Patterns, jq filters and copied heredoc text are data: `jq -r '.key'` or
// a notes heredoc naming .env opens no secret (see lib/shell-data.ts).
function commandReadsSecretFile(command: string, cwd: string): boolean {
  return commandPathCandidates(withoutShellData(command), cwd).some((candidate) =>
    isSecretPath(candidate, cwd),
  );
}

// The local inventory holds real PII used as match patterns. The model
// must never read it back: exfiltrated inventory values would dodge the very
// rules built from them. Covers the default location, $ITHILDIN_CONFIG,
// and ~/$HOME spellings. The shipped inert template stays readable.
function expandHomePrefix(filePath: string): string {
  const home = process.env.HOME ?? "";
  if (filePath.startsWith("~/")) return `${home}${filePath.slice(1)}`;
  if (home && filePath.startsWith("$HOME/")) return `${home}${filePath.slice(5)}`;
  if (home && filePath.startsWith("${HOME}/")) return `${home}${filePath.slice(7)}`;
  return filePath;
}

export function canonicalPath(filePath: string, cwd: string): string {
  const expanded = path.resolve(cwd, expandHomePrefix(filePath.replace(/^@/, "")));
  try {
    return realpathSync(expanded);
  } catch {
    return expanded;
  }
}

// A link to a secret file reads the secret under its own name, so the link's
// target decides too. Relative paths resolve against the agent's cwd.
export function isSecretPath(filePath: string, cwd: string): boolean {
  return isSecretFile(filePath) || isSecretFile(canonicalPath(filePath, cwd));
}

const INVENTORY_ENV_KEYS = [
  "CONFIG",
  "GENERALIZE",
  "ROUTES",
  "ALIAS_KEY_FILE",
  "PROXY_KEY_FILE",
] as const;

function withinDir(target: string, dir: string): boolean {
  return target === dir || target.startsWith(`${dir}${path.sep}`);
}

function resolveEnvOverride(filePath: string): string | undefined {
  const match = /^\$\{?ITHILDIN_([A-Z_]+)\}?$/.exec(filePath);
  if (!match) return filePath;
  const key = match[1]!;
  return (INVENTORY_ENV_KEYS as readonly string[]).includes(key) ? setting(key) : filePath;
}

function isOwnInventory(filePath: string, cwd: string): boolean {
  if (!filePath) return false;
  const resolved = resolveEnvOverride(filePath);
  if (!resolved) return false;
  if (/(?:^|\/)pi-session-search$/.test(resolved)) return true;
  const stripped = (resolved.split(/[?:]/)[0] ?? resolved).replace(/^@/, "");
  const lexical = path.resolve(cwd, expandHomePrefix(stripped));
  const expanded = canonicalPath(stripped, cwd);
  const candidates = lexical === expanded ? [expanded] : [lexical, expanded];
  const home = process.env.HOME ?? "";
  const protectedDirs = [path.join(configHome(), NAME), stateDir()];
  if (home) {
    protectedDirs.push(
      path.join(home, ".pi", "agent", "sessions"),
      path.join(home, ".codex", "sessions"),
    );
  }
  const piDir = process.env.PI_CODING_AGENT_DIR;
  if (piDir) protectedDirs.push(path.join(piDir, "sessions"));
  const allDirs = [...protectedDirs, ...protectedDirs.map((dir) => canonicalPath(dir, cwd))];
  if (candidates.some((p) => allDirs.some((dir) => withinDir(p, dir)))) return true;
  const claudeDir = home ? path.join(home, ".claude", "projects") : "";
  const claudeDirs = claudeDir ? [claudeDir, canonicalPath(claudeDir, cwd)] : [];
  if (
    candidates.some(
      (p) =>
        p.endsWith(".jsonl") &&
        (claudeDirs.some((dir) => withinDir(p, dir)) || p.includes("/.claude/projects/")),
    )
  )
    return true;
  const exact = new Set<string>([
    canonicalPath(configFile("config.json"), cwd),
    canonicalPath(configFile("routes.json"), cwd),
    canonicalPath(GENERALIZE_PATH, cwd),
    canonicalPath(aliasKeyPath(), cwd),
  ]);
  for (const key of INVENTORY_ENV_KEYS) {
    const val = setting(key);
    if (val) exact.add(canonicalPath(val, cwd));
  }
  return candidates.some(
    (p) =>
      exact.has(p) ||
      p.includes(`/.config/${NAME}/`) ||
      p.includes(`/.local/state/${NAME}/`) ||
      p.includes("/.pi/agent/sessions") ||
      p.includes("/.codex/sessions") ||
      p.endsWith(`/${NAME}/generalize.json`) ||
      p.endsWith(`/${NAME}/alias-key`) ||
      p.endsWith(`/${NAME}/proxy-alias-key`) ||
      p.endsWith(SESSION_KEY_SUFFIX),
  );
}

function commandReadsOwnInventory(command: string, cwd: string): boolean {
  return commandPathCandidates(command, cwd).some((candidate) => isOwnInventory(candidate, cwd));
}

// Candidate path inputs across file-touching tools (Claude, Pi, Codex, MCP).
const PATH_KEYS = [
  "path",
  "file_path",
  "filePath",
  "file",
  "notebook_path",
  "target_file",
  "target_path",
  "filename",
  "filepath",
  "source",
  "destination",
  "dest",
];

export function candidatePaths(input: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const key of PATH_KEYS) {
    const value = input[key];
    if (typeof value === "string" && value) {
      out.push(value);
    }
  }
  return out;
}

export const SYNTHESIS_NOTICE =
  "[ithildin] Synthesized placeholders above are not real data — use only as labels. " +
  "Never pass to tools, use as paths/commands/identifiers, or reverse.";

const SYNTHESIS_NOTICE_SUFFIX =
  " Sensitive numeric document fields may be rendered as strings; document schema types are not " +
  "preserved.";
// No per-message notice: redacted output carries no guidance text.
// Failure-time guidance lives in the system reminder (once per session)
// and the tool_call block errors. Ablation (8 fresh muse-spark sessions,
// 0 misuse events either way) showed the proactive notice adds nothing
// measurable here. It cost ~65 tokens per redacted message.
// Shared by Pi (appended to its system prompt) and ithildin (added to
// every redacted request), so every agent is told the same thing. It tells the
// model stand-ins are usable in local tools: an earlier "never pass a
// placeholder to a tool" wording, written before swap-back, made models
// refuse to even report a value they had seen.
export const SYNTHESIS_SYSTEM_REMINDER =
  "ITHILDIN: Personal, infrastructure and secret values in this conversation may be " +
  "replaced before you see them. Personal and infrastructure values become stable stand-ins: " +
  "names under the .example TLD, label-hex words (user-3c9d0e, person-…, host-…), n-hex name " +
  "parts (n3c9d0e), 240.0.0.0/5 and 2001:db8:: addresses, 02: MACs. Secrets become synthetic " +
  "placeholders; ⟦…⟧ marks generalized wording. Stand-ins keep roles and relationships (same " +
  "domain, same subnet, same person) and stay consistent within a session, but may differ " +
  "between sessions. When asked for such a value, give the stand-in you saw and say it is " +
  "redacted; do not refuse. Local tool calls (shell, file read/write/edit/search) may reuse " +
  "stand-ins: they are mapped back to the real values before the tool runs; a stand-in that " +
  "cannot be mapped reaches the tool unchanged, so the call fails. Stand-ins are not mapped back " +
  "for web tools or anything that leaves the machine. Output of tool calls that read secret " +
  "files (.env, private keys, credentials) is withheld, as are secret-file lines in search " +
  "results. Do not try to reverse or guess real values. Suggest the user re-run with [allow-pii] " +
  "only when they need the real value shown to them.";

// Ithildin's own boilerplate must never be redacted: a user inventory word
// colliding with it (e.g. a case-insensitive acronym matching ordinary
// prose in the notice) would otherwise rewrite the notice, the system
// reminder, and every message carrying them — corrupting guidance and
// inflating warnings. Findings wholly inside these fixed strings are dropped
// at the single choke point all interception paths share. Trip markers still
// fire there: fail-closed omission stays honest even inside boilerplate.
const BOILERPLATE_MARKERS = [SYNTHESIS_NOTICE, SYNTHESIS_NOTICE_SUFFIX, SYNTHESIS_SYSTEM_REMINDER];

// Generalized wording is final: a term inside ⟦…⟧ is never generalized
// again, or every rescan would nest another pair of brackets.
const GENERALIZED = /⟦[^⟦⟧\n]{1,80}⟧/g;

function boilerplateSpans(text: string): Array<{ start: number; end: number }> {
  const spans: Array<{ start: number; end: number }> = [];
  for (const match of text.matchAll(GENERALIZED))
    spans.push({ start: match.index, end: match.index + match[0].length });
  for (const marker of BOILERPLATE_MARKERS) {
    let from = 0;
    while (true) {
      const at = text.indexOf(marker, from);
      if (at < 0) break;
      spans.push({ start: at, end: at + marker.length });
      from = at + 1;
    }
  }
  return spans;
}

export function latestAllowTags(messages: Message[]): Set<string> {
  const latestUser = [...messages].reverse().find((message) => message.role === "user");
  return resolveTagPriority(latestUser ? userTypedText(latestUser) : "").effectiveAllow;
}

// Real values swapped into tool calls this session, by the rule id that
// re-detects them. Output that echoes one is aliased again even when no
// scanning rule would have caught it (a host composed from known parts).
const SWAPPED = new Map<string, string>();
const SWAPPED_MAX = 2_000;

// A plain word is never remembered. Every later text has it, so once in it
// masked the word in every system prompt, tool description and message of
// every session: each prefix changed, so every cache was written again, and
// the model read a stand-in for one of its most common instructions. A value
// with a digit or a separator in it (a host, an address, a login) is what the
// memory is for. A single word of letters only stays out even when it looks
// like a name: capitalized, it starts sentences, and lowercased it is too
// often a plain word (as respelledFindings has it). The name rules still
// catch a name in prose without the memory.
//
// A short number is as common as a plain word: a line number, a size, an exit
// code, a port. One 3-digit value a rule had read as a username was
// remembered, and every copy of that number in every session after was
// masked, across restarts; the stand-in was another number, so any time a
// model wrote that one it was swapped too. Under seven digits is out: the
// shortest number that names someone on its own is a local phone number.
const BARE_NUMBER = /^\d{1,6}$/;

function tooCommon(value: string): boolean {
  if (BARE_NUMBER.test(value) || isProgramName(value) || isCodePath(value)) return true;
  return isUnitName(value) || isCodeReference(value);
}

export function rememberSwapped(value: string, ruleId: string): void {
  if (value.length < 3 || /^\p{L}+$/u.test(value) || SWAPPED.has(value)) return;
  if (tooCommon(value)) return;
  keepSwapped(value, ruleId, ++swapGeneration);
  learned = true;
}

// A value learned since the last save: saveLearned writes the memory then,
// and only then. A text first seen after a save needs no save of its own: on
// a restart it is stamped with the saved generation again, which is the one it
// had, unless a value was learned since, and that saves.
let learned = false;

export function saveLearned(): void {
  if (!learned) return;
  saveSwapped();
  learned = false;
}

// A value learned now is masked only in text first seen from now on. Text that
// went out before held it in clear, so the provider has it already: masking it
// there hid nothing and rewrote the cached prefix from that point. A system
// prompt naming an address whose domain a tool call later swapped in was
// rewritten whole on the next request (a simulated session found it:
// proxy/sim). Text seen again is the same text, so it keeps the bytes it was
// sent with; new text that echoes the value is masked as before.
//
// Generations, not times: each value learned is the next one, and a text is
// stamped with the generation it was first seen in. All three are kept across
// a restart (saveSwapped): without them a recalled value was masked in every
// text again, the clear copies sent before it was learned included, and the
// first request after each restart rewrote those conversations to the cache
// (proxy/sim/restart.ts found it). State from before generations were kept
// recalls each value as generation 0: masked everywhere, as it was then.
const SWAPPED_SINCE = new Map<string, number>();
const TEXT_SEEN = new Map<string, number>();
const TEXT_SEEN_MAX = 200_000;
let swapGeneration = 0;

function keepSwapped(value: string, ruleId: string, since: number): void {
  if (SWAPPED.size >= SWAPPED_MAX && !SWAPPED.has(value)) {
    const oldest = SWAPPED.keys().next().value!;
    SWAPPED.delete(oldest);
    SWAPPED_SINCE.delete(oldest);
  }
  SWAPPED.set(value, ruleId);
  // A value already known keeps its generation: recalling one learned in this
  // process must not reach back into the text from before it.
  if (!SWAPPED_SINCE.has(value)) SWAPPED_SINCE.set(value, since);
}

// The generation a text was first seen in. A text goes by a digest, keyed
// when there is a memory to save it in (a short text is often a value itself,
// and the file must not hold one in a form that can be guessed back), so the
// map does not hold every body again either.
function firstSeen(text: string): number {
  const key = recall ? recall.textKey(text) : createHash("sha1").update(text).digest("base64");
  const known = TEXT_SEEN.get(key);
  if (known !== undefined) return known;
  if (TEXT_SEEN.size >= TEXT_SEEN_MAX) TEXT_SEEN.delete(TEXT_SEEN.keys().next().value!);
  TEXT_SEEN.set(key, swapGeneration);
  seenChanged = true;
  return swapGeneration;
}

let seenChanged = false;

// The generations beside the memory's file: the counter, and each text's.
const seenFile = (file: string) => file.replace(/\.json$/, "") + "-seen.json";

function loadSeen(file: string): void {
  let saved: { generation?: unknown; seen?: unknown };
  try {
    saved = JSON.parse(readFileSync(seenFile(file), "utf8")) as typeof saved;
  } catch {
    return;
  }
  if (!Number.isInteger(saved.generation) || !Array.isArray(saved.seen)) return;
  // Never backwards: a value learned in this process before the load keeps a
  // generation above every text seen after it.
  swapGeneration = Math.max(swapGeneration, saved.generation as number);
  for (const entry of saved.seen as unknown[])
    if (Array.isArray(entry) && typeof entry[0] === "string" && Number.isInteger(entry[1]))
      if (!TEXT_SEEN.has(entry[0])) TEXT_SEEN.set(entry[0], entry[1] as number);
}

function saveSeen(file: string): void {
  if (!seenChanged) return;
  const saved = { generation: swapGeneration, seen: [...TEXT_SEEN] };
  try {
    const tmp = `${seenFile(file)}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(saved), { mode: 0o600 });
    renameSync(tmp, seenFile(file));
    seenChanged = false;
  } catch {
    // Lost, the next restart masks a recalled value everywhere: one cache
    // write for the conversations that hold it in clear.
  }
}

// The memory across a restart (lib/recall.ts): loaded at start, written with
// the other state, and searched before each text so a value swapped before
// the restart is masked again in the history that still holds it.
let recall: Recall | undefined;
let recallFile: string | undefined;

export function loadSwapped(key: Buffer, file: string): void {
  recall = new Recall(key);
  recallFile = file;
  recall.load(file);
  loadSeen(file);
}

export function saveSwapped(): void {
  if (!recall || !recallFile) return;
  const lines = [...SWAPPED]
    .map(([value, ruleId]) => recall!.entry(value, ruleId, SWAPPED_SINCE.get(value)))
    .filter((line): line is Record<string, unknown> => line !== undefined);
  recall.save(recallFile, [...recall.entries(), ...lines].slice(-SWAPPED_MAX));
  saveSeen(recallFile);
}

// Multi-word personal values already masked, found again in another case or
// spelling: lowercased, upper-cased, snake_cased, or with two words in the
// other order. Run together (bernardkwasniew) is out: it hit identifiers. A rule that
// wants capitals ("Bernard Kwasniew") missed `bernard kwasniew`, so an agent
// could read past a stand-in by lowercasing its input. Values this text is
// masking count too, so a respelled copy beside the first is caught. Single
// words stay out: a lowercased one-word name is too often a plain word.
// Rules whose values are people's names. Logins and hosts (first.last,
// build-box) have their own caseless matching, and as names they turned
// "first last" in prose into a stand-in.
const NAME_RULE =
  /^pii-(?:gazetteer-name|labeled-name|titled-name|customer-name|personal-name|inventory-)/;

// A longer run is a list of capitals the name rule took whole. Every later text
// is searched for phrases up to the longest name, so one 4,000-word run made
// 25 KB of numbers take half a minute.
const NAME_WORDS_MAX = 16;

type Respelling = { ruleId: string; plain: boolean; reversed: boolean };

export function respelledFindings(text: string, raw: LocatedFinding[]): LocatedFinding[] {
  // Lowercased key -> the rule that found it; `plain`: every word is also a
  // first name ("Will Mark"), so lowercased or reversed it is ordinary prose
  // and only capitals or joining punctuation count.
  const values = new Map<string, Respelling>();
  const add = (value: string, ruleId: string) => {
    const words = value.split(/[\s_.-]+/).filter(Boolean);
    if (words.length < 2 || words.length > NAME_WORDS_MAX) return;
    if (!words.every((word) => /^\p{L}{2,}$/u.test(word))) return;
    const plain = words.every((word) => FIRST_NAMES.has(word.toLowerCase()));
    const key = words.join(" ").toLowerCase();
    if (!values.has(key)) values.set(key, { ruleId, plain, reversed: false });
    // Surname first, as exports and forms write it ("Kwasniew, Bernard").
    if (words.length === 2) {
      const reversed = [words[1], words[0]].join(" ").toLowerCase();
      if (!values.has(reversed)) values.set(reversed, { ruleId, plain, reversed: true });
    }
  };
  for (const known of aliases().known())
    if (NAME_RULE.test(known.ruleId)) add(known.value, known.ruleId);
  for (const finding of raw)
    if (NAME_RULE.test(finding.ruleId)) add(finding.secretValue, finding.ruleId);
  if (values.size === 0) return [];
  let longest = 0;
  for (const key of values.keys()) longest = Math.max(longest, key.split(" ").length);
  // Words, then each run of up to `longest` of them looked up in the map. A
  // RegExp built from the values held them in its source, and a profiler dump
  // pasted into a session printed it: the words of every learned name went
  // upstream, joined by `[ _.,-]+`, which nothing matched. Separators on one
  // line only: a name's first word at a line end and a plain word starting
  // the next are not a name.
  const words = [...text.matchAll(/[\p{L}\p{N}]+/gu)];
  const out: LocatedFinding[] = [];
  for (let i = 0; i < words.length; i++) {
    let found: { end: number; entry: Respelling } | undefined;
    let key = words[i]![0].toLowerCase();
    for (let j = i + 1; j < words.length && j - i < longest; j++) {
      const gapStart = words[j - 1]!.index + words[j - 1]![0].length;
      if (!/^[ _.,-]+$/.test(text.slice(gapStart, words[j]!.index))) break;
      key += ` ${words[j]![0].toLowerCase()}`;
      const entry = values.get(key);
      if (entry) found = { end: j, entry };
    }
    if (!found) continue;
    const start = words[i]!.index;
    const last = words[found.end]!;
    const spelled = text.slice(start, last.index + last[0].length);
    const entry = found.entry;
    i = found.end;
    if (entry.plain && (entry.reversed || (/ /.test(spelled) && spelled !== spelled.toUpperCase())))
      continue;
    out.push({
      ruleId: entry.ruleId,
      description: "Masked value in another case or spelling",
      category: "pii",
      matchRedacted: "[respelled]",
      secretValue: spelled,
      start,
      end: start + spelled.length,
    });
  }
  return out;
}

function swappedFindings(text: string): LocatedFinding[] {
  const seen = firstSeen(text);
  // A program name or short number saved before rememberSwapped turned it
  // away is dropped as it is found, so the next save leaves it out.
  if (recall)
    for (const { value, ruleId, since } of recall.find(text))
      if (!tooCommon(value)) keepSwapped(value, ruleId, since);
  if (SWAPPED.size === 0) return [];
  const lower = text.toLowerCase();
  const out: LocatedFinding[] = [];
  for (const [value, ruleId] of SWAPPED) {
    if ((SWAPPED_SINCE.get(value) ?? 0) > seen) continue;
    const needle = value.toLowerCase();
    for (let at = lower.indexOf(needle); at >= 0; at = lower.indexOf(needle, at + needle.length)) {
      // Whole tokens only: a swapped "acme" must not rewrite "acmeville".
      const before = text[at - 1] ?? "";
      const after = text[at + needle.length] ?? "";
      if (/[\p{L}\p{N}_]/u.test(before) || /[\p{L}\p{N}_]/u.test(after)) continue;
      const secretValue = text.slice(at, at + needle.length);
      out.push({
        ruleId,
        description: "Value swapped into a tool call",
        category: "pii",
        matchRedacted: "[swapped]",
        secretValue,
        start: at,
        end: at + needle.length,
      });
    }
  }
  return out;
}

// The tags that let a protected read through, apart from what the read names,
// for a caller that keeps the second (the proxy, per tool call).
export function secretReadAllowed(allowTags: Set<string>): boolean {
  return allowTags.has("secret");
}

export function inventoryReadAllowed(allowTags: Set<string>): boolean {
  return allowTags.has("pii") || allowTags.has("all");
}

export function blocksSecretAccess(
  toolName: string,
  command: string,
  targets: string[],
  allowTags: Set<string>,
  cwd: string,
): boolean {
  if (secretReadAllowed(allowTags)) return false;
  return (
    (toolName === "bash" &&
      (commandReadsSecretFile(command, cwd) || commandSendsCookies(command))) ||
    targets.some((target) => isSecretPath(target, cwd))
  );
}

// Inventory reads are PII-gated rather than secret-gated: the file holds
// match patterns, and [allow-pii]/[allow-all] is the matching bypass.
export function blocksInventoryAccess(
  toolName: string,
  command: string,
  targets: string[],
  allowTags: Set<string>,
  cwd: string,
): boolean {
  if (inventoryReadAllowed(allowTags)) return false;
  return (
    (toolName === "bash" && commandReadsOwnInventory(command, cwd)) ||
    targets.some((target) => isOwnInventory(target, cwd))
  );
}
