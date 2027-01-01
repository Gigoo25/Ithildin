import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import {
  entropy,
  isCodeIdentifier,
  isNotSecretShaped,
  isPlaceholder,
  isProseAssignment,
  keyDescribesRatherThanHolds,
} from "./shapes.ts";
import {
  getValidator,
  isPrivateIpv6,
  isReservedIpv4,
  isReservedIpv6,
  isValidIpv4,
  validateBitcoinAddress,
  validateBrCpf,
  validateCaSin,
  validateDiscordBotToken,
  validateNostrNsec,
  validatePassportMrz,
  validateUkNhs,
  validateUsAbaRouting,
  validateWifPrivateKey,
} from "./validators.ts";
import { COMMON_SECOND_WORDS } from "./common-words.ts";
import { FIRST_NAMES } from "./first-names.ts";
import { ALIAS_LABEL } from "./aliases.ts";
import { configFile, setting } from "./names.ts";
import { assert } from "./assert.ts";
import { CONTEXT_RULES } from "./context-rules.ts";
import { isMisread, TYPE_NAMES } from "./misreads.ts";
import { isGenericAccount } from "./generic-names.ts";
import { isCommandPassword, isLiteralCredential, isLiteralPassword } from "./context-validators.ts";

export type Category = "secret" | "pii";

export interface Finding {
  ruleId: string;
  description: string;
  category: Category;
  matchRedacted: string;
  secretValue: string;
  score?: number;
}

// Half-open UTF-16 offsets into the exact text that was scanned:
// text.slice(start, end) === secretValue.
export interface LocatedFinding extends Finding {
  start: number;
  end: number;
}

// Normalize a rule regex once so match indices are always available.
// Preserves every other flag and matching semantics. It only adds g/d.
function ensureIndices(re: RegExp): RegExp {
  let flags = re.flags;
  if (!flags.includes("g")) flags += "g";
  if (!flags.includes("d")) flags += "d";
  if (flags === re.flags) return re;
  return new RegExp(re.source, flags);
}

// Street wording as mailing lists and databases print it, all in capitals.
const CAPITALS_SUFFIX =
  String.raw`(?:STREET|ST|AVENUE|AVE|ROAD|RD|BOULEVARD|BLVD|LANE|LN|DRIVE|DR|COURT|CT|` +
  String.raw`CIRCLE|CIR|PARKWAY|PKWY|TERRACE|TER|PLACE|PL|PLAZA|PLZ|WAY|TRAIL|TRL|` +
  String.raw`HIGHWAY|HWY|ALLEY|ALY|TURNPIKE|TPKE|FREEWAY|FWY|EXPRESSWAY|EXPY|` +
  String.raw`CROSSING|XING|HEIGHTS|HTS|LANDING|LNDG|SQUARE|SQ)\b(?![-_])`;
const CAPITALS_STREET = String.raw`(?:[A-Z0-9][A-Z0-9.'-]{0,23} ){1,4}${CAPITALS_SUFFIX}`;
const CAPITALS_FILLER =
  "THE|A|AN|OF|IN|ON|AT|PER|TO|FOR|NO|NOT|IS|ARE|AND|OR|BY|FROM|WITH|THIS|ONE";
// Starts after a filler word, so "SHIP TO QUODOR RD" keeps its street.
const CAPITALS_LONE_WORDS =
  String.raw`(?:(?!(?:${CAPITALS_FILLER}) )` + String.raw`[A-Z0-9][A-Z0-9.'-]{0,23} ){1,4}`;
const CAPITALS_UNIT =
  String.raw`(?:(?:APT|APARTMENT|SUITE|STE|UNIT|BLDG|FLOOR|FL|LOT|TRLR)` +
  String.raw`\b\.? ?#?|#) ?`;

// "3 FILES IN PLACE" and "404 NO WAY" are sentences in capitals.
function capitalsStreet(value: string): boolean {
  const words = value.split(" ");
  return (
    words.some((word) => /^(?:[A-Z][A-Z.'-]{2,}|\d+(?:ST|ND|RD|TH))$/.test(word)) &&
    !/(?:^| )(?:THE|AN|OF|IN|ON|PER|TO|FOR|NO|NOT|IS|ARE|AND|OR|BY|FROM|WITH|THIS|ONE) /.test(value)
  );
}

interface Rule {
  id: string;
  description: string;
  regex: RegExp;
  secretGroup?: number;
  entropyThreshold?: number;
  // `match` is the whole match, for rules that check which label fired.
  validate?: (str: string, match?: RegExpMatchArray) => boolean;
  category: Category;
  contextWords?: string[];
  requireContext?: boolean;
  // Words that, found near a match, say it is not what the rule is looking for —
  // the mirror of contextWords. The postal-code rule uses it: `65536 bytes` and
  // `max 3` are five-digit numbers beside a word that says they are not places.
  excludeContext?: string[];
  contextWindow?: number;
  // Stand-in label for PII findings (`person` -> person-3c9d0e).
  label?: string;
  // Exact inventory value, kept in memory so its stand-in can be minted at
  // session start and swapped back even when it has not appeared yet.
  inventoryLiteral?: string;
  // Required literal substring(s) for built-in rules, checked with indexOf
  // before entering vm.runInThisContext. User overrides leave this unset.
  prefilters?: { needles: readonly string[]; ignoreCase: boolean };
  // Generalized wording that replaces every match (see GeneralizeEntry).
  generalize?: string;
  generalizeScope?: "everywhere" | "prompts";
}

// JSON representation of a rule, as written in config files. The `regex` is a
// source string (not a RegExp literal), compiled at load time. `validate` is a
// name into the VALIDATORS registry.
export interface RuleConfig {
  id: string;
  description: string;
  regex: string;
  flags?: string;
  secretGroup?: number;
  entropyThreshold?: number;
  validate?: string;
  category: Category;
  contextWords?: string[];
  requireContext?: boolean;
  // See Rule.excludeContext.
  excludeContext?: string[];
  contextWindow?: number;
  // See Rule.label.
  label?: string;
}

// Top-level config file: a context window override plus a list of rules.
// User config files use the same shape and can override built-in rules by id.
export interface EngineConfig {
  contextWindow?: number;
  // Per-hook scan envelope in milliseconds. Optional: the default is sized
  // for multi-megabyte sessions, and ITHILDIN_SCAN_BUDGET_MS wins.
  scanBudgetMs?: number;
  // "stand-ins" (default): meaningful, stable replacements for PII.
  // "tokens": the older __ITHILDIN_<TYPE>_<N>__ placeholders.
  aliases?: "stand-ins" | "tokens";
  rules: RuleConfig[];
  inventory?: InventoryEntry[];
  generalize?: GeneralizeEntry[];
}

// Words replaced by a general phrase, so meaning survives without the
// specifics: { id: "medical", terms: ["migraine", "headache"],
// replace: "minor neurological condition" }. Whole words, case-insensitive
// unless caseSensitive. One phrase stands for many terms, so it can never be
// swapped back.
export interface GeneralizeEntry {
  id: string;
  terms: string[];
  replace: string;
  caseSensitive?: boolean;
  // "everywhere" (default): prompts, tool output, and the provider payload.
  // "prompts": only text you type, so files that use these words (code,
  // configs) stay readable and editable.
  scope?: "everywhere" | "prompts";
}

export const GENERALIZE_ID_PREFIX = "pii-generalize-";
const MAX_GENERALIZE_TERMS = 1_000;

export interface InventoryEntry {
  id: string;
  literal: string;
  match: "token" | "phrase";
  caseSensitive?: boolean;
  label?: string;
}

export const INVENTORY_ID_PREFIX = "pii-inventory-";
export const MAX_INVENTORY_ENTRIES = 500;

// Key names that pair with "Press" or "Click" in prose and never with a real
// surname. The gazetteer rule compares its second word against this set.
const KEY_WORDS = new Set([
  "alt",
  "backspace",
  "cmd",
  "command",
  "control",
  "ctrl",
  "delete",
  "down",
  "end",
  "enter",
  "esc",
  "escape",
  "home",
  "insert",
  "left",
  "option",
  "pagedown",
  "pageup",
  "return",
  "right",
  "shift",
  "space",
  "tab",
  "up",
]);

// Extensions that make a capitalized last word a file name rather than a
// surname. An allowlist, not a general `.[a-z]+` shape: "Mark Shelton.jr" is
// a person, and a privacy tool keeps that finding.
const FILE_EXTENSIONS = new Set([
  "c",
  "cc",
  "cfg",
  "conf",
  "cpp",
  "cs",
  "css",
  "csv",
  "go",
  "h",
  "hpp",
  "htm",
  "html",
  "ini",
  "java",
  "jpg",
  "js",
  "json",
  "jsx",
  "kt",
  "lock",
  "log",
  "lua",
  "md",
  "mjs",
  "nix",
  "pdf",
  "php",
  "png",
  "py",
  "rb",
  "rs",
  "sh",
  "sql",
  "svg",
  "swift",
  "toml",
  "ts",
  "tsx",
  "txt",
  "xml",
  "yaml",
  "yml",
  "zsh",
]);

// Stock example names in docs and fixtures.
const PLACEHOLDER_PEOPLE = new Set(["john doe", "jane doe", "john smith", "jane smith"]);

export function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// Gap between the characters of a spaced-out value: `od -c` columns, `sed
// 's/./& /g'`, and a dump's line break plus its offset column. The two
// alternatives start on disjoint characters and every run is bounded, so the
// pattern cannot backtrack catastrophically.
const SPACED_GAP =
  "(?:[ \\t]{1,8}(?:\\r?\\n(?:[0-9A-Fa-f]{6,16}:?)?[ " +
  "\\t]{0,8})?|\\r?\\n(?:[0-9A-Fa-f]{6,16}:?)?[ \\t]{0,8})";
const MIN_SPACED_CHARS = 3;

// The value spelled one character at a time. Without it, `od -c` output
// carried an inventory hostname to the provider in plain sight: every
// character was there, just never next to the one before.
function spacedSource(literal: string): string | undefined {
  const chars = Array.from(literal).filter((char) => !/\s/u.test(char));
  return chars.length < MIN_SPACED_CHARS ? undefined : chars.map(escapeRegExp).join(SPACED_GAP);
}

export function compileInventoryEntry(entry: unknown): Rule {
  if (typeof entry !== "object" || entry === null)
    throw new Error("inventory entry must be an object");
  const { id, literal, match, caseSensitive, label } = entry as Record<string, unknown>;
  if (typeof id !== "string" || id.length === 0 || /\s/.test(id))
    throw new Error('inventory entry needs a whitespace-free "id"');
  if (typeof literal !== "string" || literal.trim().length === 0)
    throw new Error(`inventory "${String(id)}" has an empty literal`);
  if (match !== "token" && match !== "phrase")
    throw new Error(`inventory "${String(id)}" needs match "token" or "phrase"`);
  if (caseSensitive !== undefined && typeof caseSensitive !== "boolean")
    throw new Error(`inventory "${String(id)}" needs boolean caseSensitive`);
  if (label !== undefined && (typeof label !== "string" || !ALIAS_LABEL.test(label)))
    throw new Error(`inventory "${String(id)}" needs a lowercase one-word label`);
  const sensitive = caseSensitive ?? true;
  const spaced = spacedSource(literal);
  const body =
    spaced === undefined ? escapeRegExp(literal) : `(?:${escapeRegExp(literal)}|${spaced})`;
  // Unicode letter/number boundaries, not ASCII-only \b. An underscore ends
  // a word here: `name_data` carries the name.
  // The n of a written-out \\n (or \\t, \\r) is no part of the word after it.
  // inventoryLiterals() reads a token rule from how this source begins.
  const source =
    match === "token" ? `(?<![\\p{L}\\p{N}](?<!\\\\[ntr]))${body}(?![\\p{L}\\p{N}])` : body;
  return {
    id: `${INVENTORY_ID_PREFIX}${id}`,
    description: `Private inventory "${id}" (exact match)`,
    regex: ensureIndices(new RegExp(source, sensitive ? "gu" : "giu")),
    category: "pii",
    inventoryLiteral: literal,
    ...(label === undefined ? {} : { label }),
  };
}

const ALL_CATEGORIES: ReadonlySet<Category> = new Set(["secret", "pii"]);

// ── Context enhancement ──────────────────────────────────────────────────────

// Set from the default config during module initialisation (see buildRules).
let effectiveContextWindow = 3;

// Words as they were written, with only the punctuation around them removed.
// Splitting on punctuation made `extract-zip` supply "zip" and
// `golang.org/x/mobile` supply "mobile", so a version number beside either read
// as a postal code or a telephone number — which is to say lockfiles and
// `go.sum` could not be read.
function contextTokens(text: string): Set<string> {
  const out = new Set<string>();
  for (const raw of text.split(/\s+/)) {
    const word = raw
      .replace(/^[\p{P}\p{S}]+/gu, "")
      .replace(/[\p{P}\p{S}]+$/gu, "")
      .toLowerCase();
    if (word) out.add(word);
  }
  return out;
}

// The words of the quoted string the match is in: in `{"text":"ssn: …","n":1}`
// the label is glued to the JSON around it, and the number after it went out.
// That string alone, since the field beside it labels something else:
// `{"host":"x","version":"4.12.3.1"}` holds no address.
function ownStringTokens(before: string, after: string): Set<string> {
  const own = `${before.slice(before.lastIndexOf('"') + 1)} ${after.split('"', 1)[0]}`;
  return contextTokens(own.replace(/\\[nrt]/g, " "));
}

function hasNearbyContextWord(
  text: string,
  matchStart: number,
  matchEnd: number,
  contextWords: string[],
  windowTokens: number,
): boolean {
  if (contextWords.length === 0) return true;
  const charWindow = windowTokens * 8;
  const before = text.slice(Math.max(0, matchStart - charWindow), matchStart);
  const after = text.slice(matchEnd, matchEnd + charWindow);
  const window = `${before} ${after}`;
  const nearby = contextTokens(window);
  const own = ownStringTokens(before, after);
  const lowered = window.toLowerCase();
  return contextWords.some((raw) => {
    const word = raw.toLowerCase();
    // A label in a language that does not put spaces around its words is
    // written against the number, so it is looked for as written.
    // biome-ignore lint/suspicious/noControlCharactersInRegex: the ASCII range is the test
    if (!/^[\x00-\x7f]+$/.test(word)) return lowered.includes(word);
    // The sets hold single words, so a label of several is looked for in order.
    if (word.includes(" ")) return ` ${lowered.replace(/[^a-z0-9]+/g, " ")} `.includes(` ${word} `);
    return nearby.has(word) || own.has(word);
  });
}

// Detector blocks mirror the upstream sensitive-canary rules.
// Local rules are appended below.
// Keep default-config.json and upstream helper modules in sync with that commit.
// ── Config loading ───────────────────────────────────────────────────────────

const MODULE_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_CONFIG_PATH = join(MODULE_DIR, "default-config.json");
const USER_CONFIG_PATH = setting("CONFIG") ?? configFile("config.json");
// Generalize lists can live in their own file beside the config, so they can
// be edited (and shared) without touching the private inventory.
export const GENERALIZE_PATH =
  setting("GENERALIZE") ?? join(dirname(USER_CONFIG_PATH), "generalize.json");

function readJsonFile(filePath: string): unknown {
  return JSON.parse(readFileSync(filePath, "utf-8"));
}

// Validate a raw JSON object against the RuleConfig schema. Throws with a
// descriptive message when a required field is missing, a type is wrong, or a
// cross-field constraint is violated.
function validateRuleConfig(rc: unknown): asserts rc is RuleConfig {
  if (typeof rc !== "object" || rc === null) {
    throw new Error("rule must be an object");
  }
  const fields = rc as Record<string, unknown>;
  validateRequiredFields(fields);
  validateMatchFields(fields);
  validateContextFields(fields);
}

function validateRequiredFields(fields: Record<string, unknown>): void {
  const { id, description, regex: source, category } = fields;
  if (typeof id !== "string" || id.length === 0) {
    throw new Error('missing or empty "id" field');
  }
  if (typeof description !== "string" || description.length === 0) {
    throw new Error('missing or empty "description" field');
  }
  if (typeof source !== "string" || source.length === 0) {
    throw new Error('missing or empty "regex" field');
  }
  if (category !== "secret" && category !== "pii") {
    throw new Error(`invalid "category" ${JSON.stringify(category)} (must be "secret" or "pii")`);
  }
}

function validateMatchFields(fields: Record<string, unknown>): void {
  const { flags, secretGroup, entropyThreshold, validate: validateName } = fields;
  if (flags != null && typeof flags !== "string") {
    throw new Error('"flags" must be a string');
  }
  if (
    secretGroup != null &&
    (typeof secretGroup !== "number" || !Number.isInteger(secretGroup) || secretGroup < 0)
  ) {
    throw new Error('"secretGroup" must be a non-negative integer');
  }
  if (entropyThreshold != null && (typeof entropyThreshold !== "number" || entropyThreshold < 0)) {
    throw new Error('"entropyThreshold" must be a non-negative number');
  }
  if (validateName != null && typeof validateName !== "string") {
    throw new Error('"validate" must be a string');
  }
}

function validateContextFields(fields: Record<string, unknown>): void {
  const { contextWords, excludeContext, requireContext, contextWindow } = fields;
  for (const [name, words] of [
    ["excludeContext", excludeContext],
    ["contextWords", contextWords],
  ] as const) {
    if (
      words != null &&
      (!Array.isArray(words) || words.some((w) => typeof w !== "string" || w.length === 0))
    ) {
      throw new Error(`"${name}" must be an array of non-empty strings`);
    }
  }
  if (requireContext != null && typeof requireContext !== "boolean") {
    throw new Error('"requireContext" must be a boolean');
  }
  if (
    contextWindow != null &&
    (typeof contextWindow !== "number" || !Number.isInteger(contextWindow) || contextWindow < 1)
  ) {
    throw new Error('"contextWindow" must be a positive integer');
  }

  // Cross-field: requireContext is meaningless without contextWords
  if (requireContext === true && (!Array.isArray(contextWords) || contextWords.length === 0)) {
    throw new Error(
      '"requireContext" is true but "contextWords" is empty — context gating would be disabled ' +
        "and the rule would always fire",
    );
  }
}

// Compile a single RuleConfig (JSON) into a Rule (with compiled RegExp and
// resolved validator function). Throws on invalid regex or missing required
// fields so the caller (buildRules) can catch and warn per-rule.
export function compileRule(rc: RuleConfig): Rule {
  validateRuleConfig(rc);
  if (rc.label !== undefined && (typeof rc.label !== "string" || !ALIAS_LABEL.test(rc.label)))
    throw new Error("label must be one lowercase word");
  const { regex: source, flags, validate: validateName, ...rest } = rc;
  // matchAll requires the global flag. Make sure it is always present.
  const flagStr = flags ?? "g";
  const withG = flagStr.includes("g") ? flagStr : `${flagStr}g`;
  const rule: Rule = {
    ...rest,
    regex: ensureIndices(new RegExp(source, withG)),
  };
  if (validateName) {
    const fn = getValidator(validateName);
    if (fn) {
      rule.validate = fn;
    } else {
      throw new Error("unknown validator");
    }
  }
  return rule;
}

// Load and compile the built-in default rules from default-config.json.
function loadDefaultConfig(): EngineConfig {
  return readJsonFile(DEFAULT_CONFIG_PATH) as EngineConfig;
}

// A config file's parsed JSON, or undefined when the file is absent (the
// common case) or unreadable. JSON parse errors and permission issues are
// reported on stderr so that a broken config file is not silently ignored.
export function readConfigFile(filePath: string, name: string): unknown {
  try {
    // A FIFO or a device here would block the read until something wrote to
    // it, and a hook that never returns stalls the turn. The transcript reader
    // and the file scanner already check this. This path did not.
    if (!statSync(filePath).isFile()) {
      process.stderr.write(`ithildin: ${name} is not a regular file, ignoring\n`);
      return undefined;
    }
    return readJsonFile(filePath);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") {
      process.stderr.write(`ithildin: could not read ${name} (details withheld)\n`);
    }
    return undefined;
  }
}

// Raw user rule configs seen at startup. Applied once against defaults PLUS
// local rules (see applyUserOverrides) so a custom override of a local rule
// actually replaces it. buildRules only loads defaults and records these.
const pendingUserRuleConfigs: RuleConfig[] = [];
const pendingInventoryEntries: unknown[] = [];
const pendingGeneralizeEntries: unknown[] = [];

// Scan-budget override recorded while the config loads. Declared before
// buildRules runs (the budget section initializes after it) so module init
// order cannot leave the default in place.
let configuredScanBudgetMs: number | null = null;
let configuredAliases: "stand-ins" | "tokens" = "stand-ins";

// A positive whole number of milliseconds, or null for "not configured".
// `Number` rejects trailing junk that parseInt would silently drop.
function parseScanBudget(value: unknown): number | null {
  const parsed = typeof value === "string" ? Number(value) : value;
  return typeof parsed === "number" && Number.isInteger(parsed) && parsed >= 1 ? parsed : null;
}

export interface UserSettings {
  contextWindow: number | null;
  ruleConfigs: RuleConfig[];
  inventory: unknown[];
  generalize: unknown[];
  aliases: "stand-ins" | "tokens";
  scanBudgetMs: number | null;
}

// The settings a user config asks for, each invalid one ignored with a
// warning. `envBudget`: ITHILDIN_SCAN_BUDGET_MS, which wins over the
// file as the per-invocation override.
export function readUserSettings(userConfig: unknown, envBudget: number | null): UserSettings {
  const config = (userConfig && typeof userConfig === "object" ? userConfig : {}) as Partial<
    Record<keyof EngineConfig, unknown>
  >;
  const warn = (message: string) => process.stderr.write(`ithildin: ${message}, ignoring\n`);
  const settings: UserSettings = {
    contextWindow: null,
    ruleConfigs: [],
    inventory: [],
    generalize: [],
    aliases: "stand-ins",
    scanBudgetMs: envBudget,
  };
  const { contextWindow, rules, inventory, generalize, aliases, scanBudgetMs } = config;
  if (typeof contextWindow === "number" && Number.isInteger(contextWindow) && contextWindow >= 1) {
    settings.contextWindow = contextWindow;
  } else if (contextWindow != null) warn("invalid contextWindow in user config");
  if (Array.isArray(rules)) settings.ruleConfigs = rules as RuleConfig[];
  else if (rules != null) warn('"rules" in user config must be an array');
  if (Array.isArray(inventory)) settings.inventory = inventory;
  else if (inventory != null) warn('"inventory" in user config must be an array');
  if (Array.isArray(generalize)) settings.generalize = generalize;
  else if (generalize != null) warn('"generalize" in user config must be an array');
  if (aliases === "tokens" || aliases === "stand-ins") settings.aliases = aliases;
  else if (aliases != null) warn('aliases in user config must be "stand-ins" or "tokens"');
  if (envBudget === null) {
    settings.scanBudgetMs = parseScanBudget(scanBudgetMs);
    if (settings.scanBudgetMs === null && scanBudgetMs != null)
      warn("invalid scanBudgetMs in user config");
  }
  return settings;
}

// Build the default rule list and record user configs for the later override
// pass. buildRules skips invalid built-ins with a warning. applyUserOverrides
// and compileInventoryEntry validate user entries later.
function buildRules(): Rule[] {
  const defaultConfig = loadDefaultConfig();
  effectiveContextWindow = defaultConfig.contextWindow ?? 3;

  const defaultRules: Rule[] = [];
  for (const rc of [...defaultConfig.rules, ...CONTEXT_RULES]) {
    try {
      defaultRules.push(compileRule(rc));
    } catch (e) {
      process.stderr.write(
        `ithildin: failed to compile built-in rule ` +
          `"${(rc as { id?: unknown })?.id ?? "(unknown)"}": ` +
          `${e instanceof Error ? e.message : String(e)}\n`,
      );
    }
  }

  const settings = readUserSettings(
    readConfigFile(USER_CONFIG_PATH, "user config"),
    parseScanBudget(setting("SCAN_BUDGET_MS")),
  );
  if (settings.contextWindow !== null) effectiveContextWindow = settings.contextWindow;
  // Loops, not push(...spread): a long list would overflow the argument stack.
  for (const rc of settings.ruleConfigs) pendingUserRuleConfigs.push(rc);
  for (const entry of settings.inventory) pendingInventoryEntries.push(entry);
  for (const entry of settings.generalize) pendingGeneralizeEntries.push(entry);
  configuredAliases = settings.aliases;
  configuredScanBudgetMs = settings.scanBudgetMs;
  return defaultRules;
}

export function compileInventoryList(entries: unknown[]): Rule[] {
  const out: Rule[] = [];
  const seen = new Set<string>();
  if (entries.length > MAX_INVENTORY_ENTRIES) {
    process.stderr.write(
      `ithildin: inventory has ${entries.length} entries (max ${MAX_INVENTORY_ENTRIES}), ` +
        `truncating\n`,
    );
  }
  for (const entry of entries.slice(0, MAX_INVENTORY_ENTRIES)) {
    try {
      const rule = compileInventoryEntry(entry);
      if (seen.has(rule.id)) {
        process.stderr.write("ithildin: duplicate inventory id rejected — keeping first entry\n");
      } else {
        seen.add(rule.id);
        out.push(rule);
      }
    } catch (e) {
      process.stderr.write("ithildin: invalid inventory entry rejected (details withheld)\n");
    }
  }
  return out;
}

export function compileGeneralizeEntry(entry: unknown): Rule {
  if (typeof entry !== "object" || entry === null)
    throw new Error("generalize entry must be an object");
  const { id, terms, replace, caseSensitive, scope } = entry as Record<string, unknown>;
  if (typeof id !== "string" || !/^[A-Za-z0-9_-]+$/.test(id))
    throw new Error('generalize entry needs an "id" of letters, digits, _ or -');
  if (
    !Array.isArray(terms) ||
    terms.length === 0 ||
    terms.length > MAX_GENERALIZE_TERMS ||
    terms.some(
      (term) => typeof term !== "string" || term.trim().length === 0 || /[\n⟦⟧]/.test(term),
    )
  ) {
    throw new Error(
      `generalize "${id}" needs 1-${MAX_GENERALIZE_TERMS} non-empty single-line terms`,
    );
  }
  if (
    typeof replace !== "string" ||
    replace.trim().length === 0 ||
    replace.length > 80 ||
    /[\n⟦⟧]/.test(replace)
  ) {
    throw new Error(`generalize "${id}" needs a single-line replace of at most 80 characters`);
  }
  if (caseSensitive !== undefined && typeof caseSensitive !== "boolean")
    throw new Error(`generalize "${id}" needs boolean caseSensitive`);
  if (scope !== undefined && scope !== "everywhere" && scope !== "prompts")
    throw new Error(`generalize "${id}" needs scope "everywhere" or "prompts"`);
  // Longest first, so "chronic migraine" wins over "migraine".
  const body = [...new Set(terms as string[])]
    .sort((left, right) => right.length - left.length)
    .map((term) => escapeRegExp(term.trim()))
    .join("|");
  return {
    id: `${GENERALIZE_ID_PREFIX}${id}`,
    description: `Generalized wording "${id}"`,
    regex: ensureIndices(
      new RegExp(
        // An acronym that opens a hyphenated code of letters then digits
        // ("XYZ-STE100") names a standard, not the topic. "COVID-19" and
        // "XYZ-related" still match.
        `(?<![\\p{L}\\p{N}_])(?:${body})(?![\\p{L}\\p{N}_])(?!-\\p{L}+\\p{N})`,
        caseSensitive === true ? "gu" : "giu",
      ),
    ),
    category: "pii",
    generalize: replace.trim(),
    generalizeScope: scope === "prompts" ? "prompts" : "everywhere",
  };
}

// generalize.json: either a bare array of entries or { "generalize": [...] }.
// `parsed`: the file's JSON, undefined when there is no file.
export function generalizeList(parsed: unknown): unknown[] {
  if (parsed === undefined) return [];
  const list = Array.isArray(parsed)
    ? parsed
    : (parsed as { generalize?: unknown } | null)?.generalize;
  if (Array.isArray(list)) return list;
  process.stderr.write("ithildin: generalize file must hold an array, ignoring\n");
  return [];
}

export function compileGeneralizeList(entries: unknown[]): Rule[] {
  const out: Rule[] = [];
  const seen = new Set<string>();
  for (const entry of entries) {
    try {
      const rule = compileGeneralizeEntry(entry);
      if (seen.has(rule.id)) {
        process.stderr.write("ithildin: duplicate generalize id rejected — keeping first entry\n");
        continue;
      }
      seen.add(rule.id);
      out.push(rule);
    } catch {
      process.stderr.write("ithildin: invalid generalize entry rejected (details withheld)\n");
    }
  }
  return out;
}

// IBAN mod-97: rearrange, expand letters (A=10..Z=35), remainder must be 1.
// Written in groups, the last group may be a word that follows the number
// ("... 0130 00 EUR" reads on into a group of four): it is tried without it.
function ibanValid(value: string): boolean {
  const groups = value.split(" ");
  return ibanSum(groups.join("")) || (groups.length > 4 && ibanSum(groups.slice(0, -1).join("")));
}

function ibanSum(value: string): boolean {
  if (value.length < 15 || value.length > 34) return false;
  const rearranged = value.slice(4) + value.slice(0, 4);
  let remainder = 0;
  for (const char of rearranged) {
    const code = char >= "0" && char <= "9" ? Number(char) : char.charCodeAt(0) - 55;
    if (code < 0 || code > 35) return false;
    remainder = (remainder * (code > 9 ? 100 : 10) + code) % 97;
  }
  return remainder === 1;
}

// Attribute-path labels that make an internal-host-shaped match Nix code
// (config.home, env.local) rather than a hostname.
const NIX_ATTR_LABELS: ReadonlySet<string> = new Set([
  "config",
  "configs",
  "option",
  "options",
  "cfg",
  "systemd",
  "users",
  "env",
  "pkgs",
  "pkg",
  "lib",
  "nixos",
  "nixosmodules",
  "modules",
  "module",
  "services",
  "service",
  "home-manager",
  "manager",
]);

// First labels that make it a reference in code (`self.home`, `hm.internal`).
// Only at the front, and only before a suffix that is also a common attribute
// name: `hm.lan` and `web.self.internal` can be hosts.
const CODE_ROOTS: ReadonlySet<string> = new Set([
  "self",
  "this",
  "super",
  "cls",
  "hm",
  "inputs",
  "osconfig",
  "window",
  "settings",
  "opts",
  "options",
  "cfg",
  "ctx",
  "props",
  "process",
  "xdg",
  "homeconfigurations",
  "nixosconfigurations",
]);
const ATTR_SUFFIX = /\.(?:home|local|internal)$/i;

// Exported for the swap memory: a path masked before this was turned away is
// remembered across restarts, and would be masked from there. One letter is a
// variable (`b.home`), and names no one.
export function isCodePath(value: string): boolean {
  if (!ATTR_SUFFIX.test(value)) return false;
  const labels = value.toLowerCase().split(".");
  return CODE_ROOTS.has(labels[0]!) || (labels.length === 2 && /^[a-z]$/.test(labels[0]!));
}

// `book.home(value)`: a method call, whatever the object is called.
function isMethodCall(value: string, match: RegExpMatchArray | undefined): boolean {
  if (!match?.input || match.index == null || !ATTR_SUFFIX.test(value)) return false;
  return match.input[match.index + match[0].length] === "(";
}

// Words after a host label that are not host names: generic nouns, English
// contraction stems (`host: don't`) and literals.
const HOST_STEMS = new RegExp(
  String.raw`^(?:localhost|host|hosts|hostname|hostnames|server|servers|machine|machines|` +
    String.raw`database|db|example|test|testing|local|default|none|null|unknown|url|uri|don|` +
    String.raw`can|won|isn|aren|wasn|weren|doesn|didn|hasn|haven|couldn|wouldn|shouldn|` +
    String.raw`mustn|needn|shan|mayn|oughtn|daren|true|false|yes|no|on|off)$`,
  "i",
);

// Words that fill a user or host slot in docs, code and command templates
// (`user@host`, `host:path`, `chown user:group`, `user:password@`, `git@`,
// `const user = await …`), never an identity. One false hit here is not
// local: a matched word is learned and redacted everywhere after it.
const PLACEHOLDER_NAMES = new RegExp(
  String.raw`^(?:user|users|username|login|owner|name|me|you|someone|anonymous|guest|` +
    String.raw`nobody|root|admin|git|group|password|passwd|pass|secret|token|email|mail|` +
    String.raw`noreply|no-reply|path|paths|port|dir|file|files|addr|address|ip|domain|remote|` +
    String.raw`target|dest|destination|await|async|new|this|self|typeof|function|require|` +
    String.raw`import|demo|test|tester|example|sample|default|dummy|fake|bench)$`,
  "i",
);

// Names a machine has by default or by its role, so one names no one's machine.
const COMMON_HOSTS = new RegExp(
  String.raw`^(?:debian|ubuntu|fedora|arch|archlinux|nixos|raspberrypi|kali|centos|alpine|rocky|` +
    String.raw`laptop|desktop|macbook|imac|phone|box|container|docker|nas|router|web|app|api|dev|` +
    String.raw`prod|production|staging|build|cloud|main|master|edge|head|latest|sha\d+)$`,
  "i",
);

// Whether the word after `user@` in a prompt or an ssh command is one machine's
// own name. It is masked everywhere after this, so a common word must not pass.
function isMachineName(value: string): boolean {
  return (
    value.length >= 3 &&
    /[a-z]/i.test(value) &&
    !HOST_STEMS.test(value) &&
    !COMMON_HOSTS.test(value) &&
    !PLACEHOLDER_NAMES.test(value) &&
    !isGenericAccount(value)
  );
}

// A network named by its owner, not a status, a type or a sentence about one.
function isNetworkName(value: string): boolean {
  return (
    !/^(?:any|hidden|home|guest|wi-?fi|network|internet|ssid|(?:the|an?|your|my)\s.*)$/i.test(
      value,
    ) &&
    !/[,;]$|^\S+\.\S+$/.test(value) &&
    value.split(" ").length < 5 &&
    !HOST_STEMS.test(value) &&
    !PLACEHOLDER_NAMES.test(value) &&
    !TYPE_NAMES.test(value)
  );
}

// The rest of an IPv6 address after its first group. It may be followed by a
// colon (`root@fd00:…::1:/srv`) or, when written in full, by a port.
const IPV6_REST =
  String.raw`(?::[0-9a-f]{0,4}){0,6}(?::[0-9a-f]{1,4}|::)` +
  String.raw`(?![0-9a-f]|:(?!\d{1,5}(?![0-9a-f:]))[0-9a-f:])`;
// Cloudflare, Google and Quad9: in every resolver config, and no one's own.
const PUBLIC_RESOLVERS = /^(?:2606:4700:4700|2001:4860:4860|2620:fe)::/i;

const NAME_CHAR = String.raw`[\p{L}\p{M}\p{N}_-]`;
// `/home/notes.json` is a file; `/home/jan.jansen` is a person.
const FILE_ENDINGS =
  "(?:txt|json|jsonc|yaml|yml|toml|log|conf|cfg|ini|env|csv|html|css|png|jpe?g|svg|pdf|zip|" +
  "tar|tgz|xml|sql|nix|lock|bak|pem|key|service|git|img|iso|mjs|cjs|tsx|jsx)";
// One label: a dotted public name is public, and an internal one has its own rule.
const SHORT_HOST = String.raw`([a-z0-9][a-z0-9-]{0,61}[a-z0-9])(?![\w-]|\.\w)`;

const LATITUDE = String.raw`\blat(?:itude)?[ \t]{1,3}(-?\d{1,2}\.\d{2,15})`;
const TO_LONGITUDE =
  String.raw`°?[ \t]?[NS]?[ \t,;]{1,4}(?:and[ \t]{1,3})?` +
  String.raw`(?:longitude|long|lng|lon)[ \t]{1,3}`;

// Interpreters and package runners, which follow a host label in a command
// (`Server: python3 -m http.server`) and are never a host. python3 was
// remembered this way and masked in Codex's instructions after each restart.
const PROGRAM_NAMES = new RegExp(
  String.raw`^(?:python[0-9.]*|pip[0-9.]*|node|nodejs|bun|bunx|deno|npm|npx|pnpm|yarn|uv|uvx|` +
    String.raw`ruby|perl|php|java|bash|sh|zsh)$`,
  "i",
);

export function isProgramName(value: string): boolean {
  return PROGRAM_NAMES.test(value);
}

// Whether a labeled match is a code assignment with an expression on the
// right: `const user = msg.role === "user"`, `this.owner = pick(...)`,
// `user = a ?? b`. A name in code is a string literal, so only an unquoted
// value is read this way. One false hit renames a symbol everywhere after it.
function codeAssignment(match: RegExpMatchArray | undefined): boolean {
  if (!match?.input || match.index == null || /[:=]\s*["']/.test(match[0])) return false;
  const before = match.input.slice(Math.max(0, match.index - 16), match.index);
  if (/(?:\b(?:const|let|var|val|final|auto)\s+|[\w)\]]\.)$/.test(before)) return true;
  const after = match.input.slice(match.index + match[0].length, match.index + match[0].length + 8);
  return /^\s*(?:[=!]==?|&&|\|\||\?\??|[(\[])/.test(after);
}

// A key as tools print it: numbered (`cat -n`, Claude's Read), named
// (`grep -n`), commented, quoted, or one string literal a line. The rules knew
// only the plain, diff and arrow forms, so in every other one the marker was
// masked and the key under it sent. A closing quote ends a line of it only
// before another literal, or a word alone after a marker in a script goes too.
const KEY_EOL =
  String.raw`(?:\r?\n|(?:\\r)?\\n(?:\\\r?\n)?|(?:(?:\\r)?\\n)?["'\x60][ \t]*[+,.\\]?[ \t]*\r?\n` +
  String.raw`(?=[^\r\n]{0,60}?["'\x60][-A-Za-z0-9+/=]))`;
// The file name comes once and has a limit: it may end at any dash, and a long
// run of dashes took seconds.
const KEY_MARGIN =
  String.raw`[ \t]*(?:[\w./-]{1,200}[:-][ \t]*)?(?:(?:[-+>#*;|\u2502"'\x60]|//|b["']|` +
  String.raw`[\w.-]{1,80} *\||\d+(?:\u2192|\t|\\t|[:-]| +))[ \t]*){0,3}`;
// Any other margin, a log's for one. Never past a marker or an escape: in a
// JSON string those end the key, and the next field is not part of it.
const KEY_LEAD = String.raw`(?:(?!-----)[^\r\n\\]){0,100}?`;
const KEY_ANY = `(?:${KEY_MARGIN}|${KEY_LEAD})`;
const KEY_TEXT = "[A-Za-z0-9+/=]";
const KEY_LONG_LINE = `${KEY_LEAD}(?<!${KEY_TEXT})${KEY_TEXT}{40,}`;
const KEY_LINE_END = String.raw`[ \t]*(?=${KEY_EOL}|["'\x60]|$)`;
const KEY_NAME = "(?:(?:RSA|EC|DSA|PGP|OPENSSH|ENCRYPTED|SSH2 ENCRYPTED) )?PRIVATE KEY(?: BLOCK)?";

const LOCAL_RULES: Rule[] = [
  {
    // In place of the default one, whose body lines took few margins.
    id: "private-key",
    description: "PEM Private Key",
    regex: new RegExp(
      `-----BEGIN ${KEY_NAME}(?:-----` +
        String.raw`(?:${KEY_EOL}${KEY_MARGIN}[A-Za-z][A-Za-z0-9-]*:[^\r\n\\]*)*` +
        `(?:${KEY_EOL}${KEY_MARGIN}(?=${KEY_EOL}))?` +
        `(?:${KEY_EOL}(?:${KEY_MARGIN}${KEY_TEXT}+|${KEY_LONG_LINE})${KEY_LINE_END})*` +
        // The last line is short, so behind an unknown margin only the end
        // marker below tells it.
        String.raw`(?:${KEY_EOL}${KEY_LEAD}${KEY_TEXT}+[ \t]*(?=${KEY_EOL}${KEY_LEAD}-----END ))?` +
        `(?:${KEY_EOL}${KEY_LEAD}-----END ${KEY_NAME}-----)?)?`,
      "g",
    ),
    category: "secret",
  },
  {
    // In place of the default one, which lacked a browser session's pair: the
    // xoxc token and the xoxd cookie, which is URL-encoded.
    id: "slack-token",
    description: "Slack Token",
    regex: new RegExp(
      String.raw`(?:xox[abceprs]|xoxe\.xox[bp]|xapp|xwfp)-[0-9a-zA-Z-]{10,160}|` +
        String.raw`xoxd-[0-9a-zA-Z%+/=_-]{10,400}`,
      "g",
    ),
    category: "secret",
  },
  {
    // In place of the default one, which wanted a space after the area code's
    // parenthesis.
    id: "pii-phone-us",
    description: "US Phone Number",
    regex: /\b(\+1[\s.-]?)?\(?\d{3}(?:\)[\s.-]?|[\s.-])\d{3}[\s.-]\d{4}\b/g,
    category: "pii",
  },
  {
    id: "generic-secret",
    description: "Generic API Key / Secret",
    regex: new RegExp(
      String.raw`(api[_-]?key|secret[_-]?key|master[_-]?key|access[_-]?token|` +
        String.raw`api[_-]?secret)["']?\s*[:=]\s*["']?([A-Za-z0-9\-_.]{20,})`,
      "gi",
    ),
    secretGroup: 2,
    entropyThreshold: 3.5,
    category: "secret",
  },
  {
    id: "pypi-upload",
    description: "PyPI Upload Token",
    regex: /pypi-[A-Za-z0-9_-]{50,}/g,
    category: "secret",
  },
  {
    id: "google-oauth",
    description: "Google OAuth Access Token",
    regex: /ya29\.[A-Za-z0-9_.-]{20,}/g,
    category: "secret",
  },
  {
    id: "aws-session-token",
    description: "AWS STS Session Token",
    regex: /\b(?:IQoJb3JpZ2luX2Vj|FwoGZXIvYXdz)[A-Za-z0-9+/=]{100,}/g,
    category: "secret",
  },
  {
    id: "gcp-oauth-refresh",
    description: "Google OAuth2 Refresh Token",
    regex: /\b1\/\/[0-9A-Za-z_-]{40,}\b/g,
    category: "secret",
  },
  {
    id: "azure-sas-url",
    description: "Azure Storage Shared Access Signature URL",
    regex: /sv=20\d{2}-\d{2}-\d{2}[^\s"'<>]{0,200}&sig=([A-Za-z0-9%+/=]{40,})/gi,
    secretGroup: 1,
    category: "secret",
  },
  {
    id: "discord-bot-token",
    description: "Discord Bot Token",
    regex: /\b([MN][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38})\b/g,
    validate: validateDiscordBotToken,
    category: "secret",
  },
  {
    id: "cloudflare-token",
    description: "Cloudflare Origin CA / API Token",
    regex: /\b(?:v1\.0-[0-9a-f]{24}-[0-9a-f]{146}|cfat_[A-Za-z0-9_-]{40,})\b/g,
    category: "secret",
  },
  {
    id: "terraform-cloud-token",
    description: "Terraform Cloud / Enterprise API Token",
    regex: /\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9\-_=]{60,70}\b/g,
    category: "secret",
  },
  {
    id: "onepassword-token",
    description: "1Password Service Account Token or Secret Key",
    regex: new RegExp(
      String.raw`\b(?:ops_eyJ[A-Za-z0-9+/=_-]{100,}|` +
        String.raw`A3-[A-Z0-9]{6}-[A-Z0-9]{6}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5})\b`,
      "g",
    ),
    category: "secret",
  },
  {
    id: "modern-saas-tokens",
    description: "Modern SaaS API Token (Vercel/Netlify/Render/Resend/PostHog/PlanetScale/Figma)",
    regex: new RegExp(
      String.raw`\b(?:vc[pk]_[A-Za-z0-9]{40,}|nfp_[A-Za-z0-9]{36,}|rnd_[A-Za-z0-9]{28,}|` +
        String.raw`re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}|ph[cx]_[A-Za-z0-9]{32,}|` +
        String.raw`pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_-]{32,}|napi_[a-z0-9]{60,}|` +
        String.raw`figd_[A-Za-z0-9_-]{40,}|pul-[0-9a-f]{40}|rubygems_[0-9a-f]{48}|` +
        String.raw`xkeysib-[0-9a-f]{64}-[A-Za-z0-9]{16})\b`,
      "g",
    ),
    category: "secret",
  },
  {
    id: "auth-header-token",
    description: "Non-Bearer HTTP Authorization or API-Key Header Token",
    regex: new RegExp(
      String.raw`(?:Authorization\s*:\s*(?:Token|ApiKey|API-Key|Bot|SSWS|Splunk)\s+|` +
        String.raw`(?:X-API-Key|X-Auth-Token|Private-Token)\s*:\s*)([^\s"'` +
        "`" +
        String.raw`,;]{12,256})`,
      "gi",
    ),
    secretGroup: 1,
    entropyThreshold: 3,
    validate: (value: string) => !isNotSecretShaped(value),
    category: "secret",
  },
  {
    id: "aws-sigv4",
    description: "AWS SigV4 Signature or X-Amz-Security-Token",
    regex: new RegExp(
      String.raw`(?:AWS4-HMAC-SHA256\s+Credential=[^,\s]+,\s*SignedHeaders=[^,\s]+,\s*` +
        String.raw`Signature=|X-Amz-Security-Token=)([A-Za-z0-9%+/=_-]{40,})`,
      "gi",
    ),
    secretGroup: 1,
    category: "secret",
  },
  {
    id: "password-hash",
    description: "Password Hash (bcrypt, argon2, scrypt, sha256/512crypt, yescrypt)",
    regex: new RegExp(
      String.raw`(?:\$(?:2[aby]|5|6|y)\$[0-9a-zA-Z./$=,-]{20,}|` +
        String.raw`\$argon2(?:id?|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+|` +
        String.raw`\$scrypt\$[A-Za-z0-9+/=$,.-]{20,})`,
      "g",
    ),
    category: "secret",
  },
  {
    id: "nostr-nsec",
    description: "Nostr Private Key (nsec1, Bech32-validated)",
    regex: /\bnsec1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}\b/gi,
    validate: validateNostrNsec,
    category: "secret",
  },
  {
    id: "putty-private-key",
    description: "PuTTY Private Key (.ppk)",
    regex: new RegExp(
      String.raw`PuTTY-User-Key-File-[23]:[^\r\n\\]+(?:${KEY_EOL}${KEY_ANY}(?:Encryption|Comment|` +
        String.raw`Public-Lines|Private-Lines|Private-MAC|Private-Hash|Key-Derivation|` +
        String.raw`Argon2-[A-Za-z]+):[^\r\n\\]*|` +
        `${KEY_EOL}(?:${KEY_MARGIN}${KEY_TEXT}{16,}|${KEY_LONG_LINE}|` +
        // A block's last line may be short: the next heading tells it.
        `${KEY_ANY}${KEY_TEXT}+(?=${KEY_EOL}${KEY_ANY}P(?:ublic|rivate)-)))+`,
      "g",
    ),
    category: "secret",
  },
  {
    id: "wireguard-key",
    description: "WireGuard PrivateKey or PresharedKey",
    regex: /^\s*(?:PrivateKey|PresharedKey)\s*=\s*([A-Za-z0-9+/]{43}=)\s*$/gim,
    secretGroup: 1,
    category: "secret",
  },
  {
    id: "tailscale-key",
    description: "Tailscale Auth/Client/API Key",
    regex: /tskey-(?:auth|client|api)-[A-Za-z0-9_-]{20,}/g,
    category: "secret",
  },
  {
    id: "age-secret-key",
    description: "age Secret Key (e.g. sops-nix)",
    regex: /AGE-SECRET-KEY-1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{52,64}/g,
    category: "secret",
  },
  {
    id: "btc-address",
    description: "Bitcoin address (checksum-validated)",
    regex: /\b(?:bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g,
    validate: validateBitcoinAddress,
    category: "pii",
  },
  {
    id: "eth-address",
    description: "Ethereum address",
    regex: /\b0x[0-9a-fA-F]{40}\b/g,
    category: "pii",
  },
  {
    id: "wif-private-key",
    description: "Bitcoin WIF private key (Base58Check-validated)",
    regex: /\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b/g,
    validate: validateWifPrivateKey,
    category: "secret",
  },
  {
    id: "iban",
    description: "IBAN (mod-97 validated)",
    // Run together, or in the groups of four it is printed in.
    regex: /\b[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,3})?)\b/g,
    validate: ibanValid,
    category: "pii",
  },
  {
    // A password told in a sentence, where no assignment marks it. A word of
    // prose after "password is" ("required", "incorrect") has no digit, and
    // one that has ("sha256-hashed") is masked at no cost but a stand-in.
    id: "password-prose",
    description: "Password stated in prose",
    regex: new RegExp(
      String.raw`\b(?:password|passwd|passphrase|passcode|pwd)\s+(?:is|was|to)\s*[:=]?\s*` +
        "[\"'`]?" +
        "([^\\s\"'`]{7,127}[^\\s\"'`.,;:!?)\\]}])",
      "gi",
    ),
    secretGroup: 1,
    entropyThreshold: 3,
    validate: (value: string) => /\d/.test(value) && /\p{L}/u.test(value),
    category: "secret",
  },
  {
    // A secret handed to a command as the word after its flag; with "=" it is
    // an assignment (env-assignment). A placeholder (PASSWORD, <token>, $VAR)
    // or another flag is not one, and "-p" alone names too many other things.
    id: "cli-secret-flag",
    description: "Secret passed as a command-line flag's value",
    regex: new RegExp(
      String.raw`(?<![\w-])--?(?:[a-z0-9]+[-_]){0,3}` +
        String.raw`(?:password|passwd|passphrase|pass|pwd|secret|token|api[-_]?key)` +
        String.raw`[ \t]+["']?(?![-$<{\[])([^\s"'<>|&;]{8,256})`,
      "gi",
    ),
    secretGroup: 1,
    entropyThreshold: 3,
    validate: (value: string) => !/^[./~]|^[A-Za-z]:\\/.test(value),
    category: "secret",
  },
  {
    // In a URL or after user@, four numbers are an address, not a version.
    id: "pii-ipv4-public-authority",
    description: "Public IPv4 Address in a URL or after user@",
    regex: /(?<=:\/\/|@)\d{1,3}(?:\.\d{1,3}){3}(?![\w-]|\.\d)/g,
    validate: (value: string) =>
      value.split(".").every((octet) => Number(octet) <= 255) && !isReservedIpv4(value),
    category: "pii",
  },
  {
    // A log or an interface listing states an address by where it stands: the
    // start of an access-log line, `from … port 50122`, `inet …/24`.
    id: "pii-ipv4-public-log",
    description: "Public IPv4 Address in a log line or interface listing",
    regex: new RegExp(
      String.raw`(?<![\w.-])\d{1,3}(?:\.\d{1,3}){3}(?=[ \t]+port[ \t]+\d|` +
        String.raw`[ \t]+\S{1,64}[ \t]+\S{1,64}[ \t]+\[\d{1,2}\/[A-Z])|` +
        String.raw`(?<=\binet[ \t]|\b[Bb]an[ \t]|::ffff:)\d{1,3}(?:\.\d{1,3}){3}(?![\w-]|\.\d)`,
      "g",
    ),
    validate: (value: string) => !isReservedIpv4(value),
    category: "pii",
  },
  {
    // The default's words, "ip" and "ipv4", are whole words: a label that
    // holds one (server_ip=) or an address named by what it is (host, server)
    // was not context. The octet check keeps a version number out.
    id: "pii-ipv4-public",
    description: "Public IPv4 Address",
    regex: /\b\d{1,3}(?:\.\d{1,3}){3}\b/g,
    requireContext: true,
    contextWords: [
      "ip",
      "ipv4",
      "ips",
      "ip_address",
      "ip-address",
      "ipaddress",
      "ip_addr",
      "ipaddr",
      "server_ip",
      "host_ip",
      "public_ip",
      "external_ip",
      "remote_ip",
      "client_ip",
      "remote_addr",
      "rhost",
      "address",
      "addr",
      "host",
      "hostname",
      "server",
      "ssh",
      "ping",
      "peer",
      "endpoint",
      "origin",
      "remote",
      "client",
      "forwarded",
      "x-forwarded-for",
      "src",
      "dst",
    ],
    validate: (value: string) =>
      value.split(".").every((octet) => Number(octet) <= 255) && !isReservedIpv4(value),
    category: "pii",
  },
  {
    id: "totp-uri",
    description: "TOTP provisioning URI (seed in otpauth://)",
    regex: /otpauth:\/\/[^\s"'<>]+/gi,
    category: "secret",
  },
  {
    id: "basic-auth-header",
    description: "HTTP Basic Authorization credential",
    // As a header, and as a quoted name and value in JSON or code.
    regex: /Authorization\\*["']?\s*[:=,]\s*\\*["']?Basic\s+([A-Za-z0-9+/=]{8,})/gi,
    secretGroup: 1,
    category: "secret",
  },
  {
    // Docker's config.json and an .npmrc keep name:password as base64.
    id: "encoded-login",
    description: "Base64 name:password in a registry login",
    regex: new RegExp(
      String.raw`(?:["']auth\\*["']\s*:\s*\\*["']|\b_auth["']?\s*[:=]\s*["']?)` +
        "([A-Za-z0-9+/]{6,}={0,2})(?![A-Za-z0-9+/=])",
      "g",
    ),
    secretGroup: 1,
    validate: (value: string) =>
      /^[\x21-\x7e]+:[\x20-\x7e]+$/.test(Buffer.from(value, "base64").toString("latin1")),
    category: "secret",
  },
  {
    id: "curl-basic-auth",
    description: "Credentials in curl -u/--user (variable references excluded)",
    regex: /(?:^|[\s;|&])(?:-u|--user)\s+([^\s"'`]+:[^\s"'`]+)/g,
    secretGroup: 1,
    category: "secret",
  },
  {
    id: "wifi-psk",
    description: "WiFi preshared key / passphrase assignment",
    regex:
      /\b(?:psk|passphrase|presharedkey|pre-shared-key)["']?\s*[:=]\s*["']([^"'`\n]{8,64})["']/gi,
    secretGroup: 1,
    category: "secret",
  },
  {
    // Bare secrets with no label (`printenv KEY`, `echo $TOKEN`, base64
    // blobs): every other entropy rule is label-anchored and misses these.
    // Entire line must be one token so code and prose never match. Shape excludes
    // digests, UUIDs, SSH public keys, and nix store hashes.
    id: "lone-token-line",
    description: "Bare high-entropy token on its own line",
    regex: /^([A-Za-z0-9+/=_.-]{24,})\r?$/gim,
    secretGroup: 1,
    entropyThreshold: 4.5,
    validate: (value: string) =>
      !/^[0-9a-f]+$/i.test(value) &&
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value) &&
      !/^[a-z0-9]{32}$/.test(value) &&
      !/^[0-9a-df-np-sv-z]{32}-[a-z]/i.test(value) &&
      !/^sha(?:1|256|384|512)-[A-Za-z0-9+/]+={0,2}$/.test(value) &&
      !/^(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+|sk-ssh-)/.test(value) &&
      !(
        value.includes("/") &&
        (value.startsWith("/") ||
          value.endsWith("/") ||
          /^[A-Za-z_]\w*=\//.test(value) ||
          /(?:^|\/)[a-z0-9_.-]+(?:-[a-z0-9_.-]+)+\b/.test(value) ||
          /\.[a-z0-9]{1,8}$/i.test(value))
      ),
    category: "secret",
  },
  {
    id: "bearer",
    description: "Bearer Authorization Token",
    regex: /\bbearer\s+([A-Za-z0-9\-._~+/]{20,}={0,2})/gi,
    secretGroup: 1,
    category: "secret",
  },
  {
    id: "anchored-entropy",
    description: "High-Entropy Value in Secret-Labeled Field",
    regex: new RegExp(
      String.raw`(?<![A-Za-z0-9_-])(?:[A-Za-z0-9_-]*(?:secret|token|password|passwd|credential|` +
        String.raw`(?:api|private|access)[_-]?key|[_-]key)|key)` +
        String.raw`["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_.-]{20,})`,
      "gi",
    ),
    secretGroup: 1,
    entropyThreshold: 3.5,
    validate: (value: string) => !/^[0-9a-f]{32,}$/i.test(value) && /[0-9A-Z]/.test(value),
    category: "secret",
  },
  {
    id: "pii-ipv4",
    description: "IPv4 Address (private range)",
    regex: new RegExp(
      String.raw`\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|` +
        String.raw`3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b`,
      "g",
    ),
    validate: isValidIpv4,
    category: "pii",
  },
  // The IPv6 side of the ranges above: link-local and unique-local, tailnet
  // addresses among them, masked without a context word as private IPv4 is.
  // The first group is spelled out whole, so `fd::read` or a bare `fe80`
  // never starts a match; the validator rejects a malformed address.
  {
    id: "pii-ipv6-private",
    description: "IPv6 Address (link-local or unique-local)",
    regex: new RegExp(
      String.raw`(?<![0-9a-f:])(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f])` + IPV6_REST,
      "gi",
    ),
    category: "pii",
    validate: isPrivateIpv6,
  },
  {
    // Global addresses all start with 2 or 3 and a full first group, so one needs
    // no label either: no time, MAC or C++ path has that shape.
    id: "pii-ipv6-public",
    description: "IPv6 Address (public)",
    regex: new RegExp(String.raw`(?<![0-9a-z:.])[23][0-9a-f]{3}` + IPV6_REST + "(?![g-z])", "gi"),
    category: "pii",
    validate: (value: string) =>
      !isReservedIpv6(value) && !value.endsWith("::") && !PUBLIC_RESOLVERS.test(value),
  },
  {
    id: "pii-home-user",
    description: "Username in home-directory path (generic)",
    // Three characters at least, as in pii-user-at-host, unless a dot and a
    // separator make it a full name (`j.smith\`). Windows paths come with one
    // backslash, doubled for each JSON string around them. The shared profiles
    // every machine has (Public, Shared, Default) name no one.
    regex: new RegExp(
      String.raw`(?:\/(?:home|Users)\/|\b[A-Z]:\\{1,8}Users\\{1,8})` +
        String.raw`(?!(?:Public|Shared|Default|All Users)\b)` +
        String.raw`([\p{L}_]${NAME_CHAR}{0,30}(?:\.${NAME_CHAR}{1,30}){1,2}(?=[\\/])|` +
        String.raw`[\p{L}_]${NAME_CHAR}{2,30}(?:\.(?!${FILE_ENDINGS}\b)\p{L}${NAME_CHAR}{2,30}` +
        String.raw`(?!${NAME_CHAR}|\.\p{L}))?)`,
      "giu",
    ),
    secretGroup: 1,
    category: "pii",
  },
  // Cloud account identifiers. A bare twelve digits or a UUID has no safe
  // shape, so each fires only where its context says what it is.
  {
    id: "pii-aws-account",
    description: "AWS account number in an ARN or an account field",
    regex: new RegExp(
      String.raw`(?:\barn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:` +
        String.raw`|\baccount(?:[_-]?id)?["']?\s*[:=]\s*["']?)(\d{12})\b`,
      "gi",
    ),
    secretGroup: 1,
    category: "pii",
  },
  {
    id: "pii-azure-tenant",
    description: "Azure subscription or tenant id",
    regex: new RegExp(
      String.raw`(?:\/subscriptions\/|\b(?:subscription|tenant)(?:[_-]?id)?["']?\s*[:=]\s*["']?)` +
        String.raw`([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})\b`,
      "gi",
    ),
    secretGroup: 1,
    category: "pii",
  },
  // Bucket names are 3-63 of [a-z0-9.-]. Two rules, as a rule takes one
  // capture group: the s3:// form and the virtual-hosted one, which ends at
  // .s3. or .s3-<region>. before amazonaws.com.
  {
    id: "pii-s3-bucket",
    description: "S3 bucket in an s3:// URI",
    regex: /\b[sS]3:\/\/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])/g,
    secretGroup: 1,
    category: "pii",
  },
  {
    id: "pii-s3-bucket-capitals",
    description: "S3 bucket in an s3:// URI typed in capitals",
    regex: /\bS3:\/\/([A-Z0-9][A-Z0-9.-]{1,61}[A-Z0-9])(?![A-Za-z0-9])/g,
    secretGroup: 1,
    category: "pii",
  },
  {
    id: "pii-s3-bucket-host",
    description: "S3 bucket in a bucket hostname",
    regex: /\b([a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.s3[.-](?:[a-z0-9-]+\.)*amazonaws\.com\b/g,
    secretGroup: 1,
    category: "pii",
  },
  // Generic structural patterns. Single-label hostnames and bare login names
  // have no safe generic shape (any word could be one), so the fleet
  // inventory above still covers those. These fire on structure instead:
  // internal-only DNS suffixes, Tailscale CGNAT addresses, home-dir paths,
  // user@host addresses, and labeled username assignments.
  {
    // The same internal label with the company's own domain behind it
    // (`db1.corp.acme.com`), where pii-internal-host stops at the label. A real
    // ending is required: `sun.internal.util.Foo` is a package.
    id: "pii-internal-host-domain",
    description: "Internal hostname under a company domain",
    regex: new RegExp(
      String.raw`(?<![\w./@-])((?:[A-Za-z0-9-]{1,63}\.){1,6}(?:corp|internal|intranet|lan|intra)` +
        String.raw`(?:\.[A-Za-z0-9-]{1,63}){1,3}\.(?:com|net|org|io|co|dev|app|cloud|ai|tech|` +
        String.raw`eu|us|uk|nl|be|de|fr|es|it|ch|at|se|no|dk|fi|pl|ie|pt|cz|ca|au|nz|jp|in|br))` +
        String.raw`(?![\w(-]|\.\w)`,
      "gi",
    ),
    validate: (value: string) => !/(?:^|\.)example\.(?:com|net|org)$/i.test(value),
    secretGroup: 1,
    category: "pii",
  },
  {
    id: "pii-cloud-host",
    description: "Cloud machine name that spells out its address",
    regex: /(?<![\w-])(?:ec2|ip)-\d{1,3}(?:-\d{1,3}){3}(?![\w-])/g,
    category: "pii",
  },
  {
    // pii-user-at-host masks the login alone, since what follows an @ is often a
    // version or a branch. A shell prompt and a remote path show it is a machine.
    id: "pii-prompt-host",
    description: "Hostname in a shell prompt or remote path",
    regex: new RegExp(
      String.raw`(?<![\w./-])[a-z_][a-z0-9_.-]{0,30}@${SHORT_HOST}(?=:[~/]|` +
        String.raw`[ \t][^\]\r\n]{1,80}\][#$%]|[ \t]\S{1,80}[ \t][#$%](?:[ \t]|$)|[ \t]MINGW)`,
      "gim",
    ),
    secretGroup: 1,
    validate: isMachineName,
    category: "pii",
  },
  {
    id: "pii-ssh-host",
    description: "Hostname given to ssh or a copy over ssh, or in a public key's comment",
    regex: new RegExp(
      String.raw`(?:\b(?:ssh|scp|sftp|rsync|mosh|sshfs|ssh-copy-id)[ \t]` +
        String.raw`(?:[^\r\n;|&]{0,200}?[ \t'"])?|` +
        String.raw`\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d{3})[ \t]+` +
        String.raw`AAAA[\w+/=]{30,2000}[ \t]+)` +
        String.raw`[a-z_][a-z0-9_.-]{0,30}@${SHORT_HOST}`,
      "gi",
    ),
    secretGroup: 1,
    validate: isMachineName,
    category: "pii",
  },
  {
    id: "pii-internal-host",
    description: "Internal hostname (generic)",
    // Flat quantifiers only: the nested-label form catastrophized on
    // dot-chains (6.5s per 40KB). Structure is validated in code instead.
    // A file extension after the suffix makes it a file name:
    // `settings.local.json` is Claude Code's own settings file, not a host.
    regex: new RegExp(
      String.raw`\b([A-Za-z0-9][A-Za-z0-9.-]{0,300}\.(?:local|lan|home|internal|corp|intranet|` +
        String.raw`ts\.net))\b(?!\.(?:json|jsonc|ya?ml|toml|ini|conf|cfg|env|txt|md|js|ts|py|` +
        String.raw`sh|xml|lock)\b)`,
      "gi",
    ),
    validate: (value: string, match?: RegExpMatchArray) => {
      if (isCodePath(value) || isMethodCall(value, match)) return false;
      // Nix attribute paths wear the same shape (config.home, env.local):
      // refuse matches built from Nix-ecosystem labels.
      const labels = value.toLowerCase().split(".");
      labels.pop(); // the TLD-ish suffix is not evidence either way
      return (
        labels.length > 0 &&
        labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) &&
        !labels.some((label) => NIX_ATTR_LABELS.has(label))
      );
    },
    category: "pii",
  },
  {
    // E.164 as configs, APIs and contact exports store it: no separators,
    // so pii-phone-us misses it, and the country rules take a slice. The
    // plus must start the token: "x + 100000000" and "1e+10000000" pass.
    id: "pii-phone-e164",
    description: "Phone number in compact international form: +, country code, up to 15 digits",
    regex: /(?<![\w+])\+[1-9]\d{7,14}\b/g,
    category: "pii",
  },
  {
    id: "pii-tailscale-ip",
    description: "CGNAT/Tailscale IPv4 Address (100.64/10)",
    // A trailing "/N" makes the value a documented range (100.64.0.0/10),
    // not a host address, so the prefix length stays readable.
    regex: /\b(100\.(?:6\d|7\d|8\d|9\d|1[0-2]\d)\.\d{1,3}\.\d{1,3})\b(?!\/\d)/g,
    category: "pii",
  },
  {
    // Bare public IPs with no label (`curl ifconfig.me` output). Version
    // numbers die on the octet check. Private ranges stay with pii-ipv4.
    id: "pii-ipv4-lone",
    description: "Bare public IPv4 on its own line",
    regex: /^(\d{1,3}(?:\.\d{1,3}){3})\r?$/gim,
    validate: (value: string) =>
      value.split(".").every((octet) => Number(octet) <= 255) && !isReservedIpv4(value),
    category: "pii",
  },
  {
    id: "pii-mac",
    description: "MAC address (device fingerprint)",
    // Not a piece of a labelled fingerprint, which is public and read as five
    // addresses. Unlabelled, a long run may be a key in hex, so it stays.
    regex: new RegExp(
      String.raw`(?<!(?:fingerprint|\bsha-?\d{1,3}|\bmd5)["']?\s{0,3}[:=]\s{0,3}["']?` +
        String.raw`(?:[0-9a-f]{2}[:-]){0,31})\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b`,
      "gi",
    ),
    category: "pii",
  },
  {
    id: "pii-machine-id",
    description: "Machine ID / NixOS hostId assignment",
    regex:
      /(?:\bmachine[-_ ]?id|\bhost-?ids?)["']?\s*[:=]\s*["']?([0-9a-f]{8}(?:[0-9a-f]{24})?)\b/gi,
    secretGroup: 1,
    category: "pii",
  },
  {
    id: "pii-ssid",
    description: "WiFi network name assignment",
    regex: /\be?ssid["']?\s*[:=]\s*["']([^"'`\n]{1,32})["']/gi,
    secretGroup: 1,
    category: "pii",
  },
  {
    // As `iw`, `netsh` and hostapd.conf print one. Capitals or the line's start,
    // since `ssid: string` and `ssid=ssid,` are code.
    id: "pii-ssid-line",
    description: "WiFi network name on a line of its own, unquoted",
    regex: new RegExp(
      String.raw`(?:^[ \t]*SSID(?:[ \t]+\d{1,2})?[ \t]*:[ \t]+|^ssid=)` +
        String.raw`(?![\s"'$<({[])([^\r\n"'\x60(){}<>$]{1,32}?)[ \t]*$`,
      "gm",
    ),
    secretGroup: 1,
    validate: isNetworkName,
    category: "pii",
  },
  {
    // Further along a line the name has no clear end, so it is one word that
    // someone made up: `Karelhof-Boven`, `Karelhof24`, and not `Pre-shared`.
    id: "pii-ssid-inline",
    description: "WiFi network name after its label inside a line",
    regex: new RegExp(
      String.raw`\bSSID:[ \t]+([A-Z][A-Za-z]{0,30}(?:[-_](?=[A-Z0-9])|\d)[\w-]{0,30}(?<![_-]))` +
        String.raw`(?![A-Za-z0-9])`,
      "g",
    ),
    secretGroup: 1,
    validate: isNetworkName,
    category: "pii",
  },
  {
    id: "pii-ssid-connect",
    description: "WiFi network name given to nmcli",
    regex: new RegExp(
      String.raw`\bnmcli\b[^\r\n;|&]{0,80}?[ \t]wifi[ \t]+connect[ \t]+` +
        String.raw`(["']?)([^\r\n"'\x60$<]{1,32}?)\1(?=\s|$)`,
      "g",
    ),
    secretGroup: 2,
    validate: isNetworkName,
    category: "pii",
  },
  // US financial/travel identifiers have no checksum or fixed prefix, so
  // both require a nearby label. Bare digit runs stay untouched.
  {
    id: "pii-us-bank-account",
    description: "US bank account number (context-gated)",
    regex: /\b\d{8,17}\b/g,
    requireContext: true,
    // No "wire": item lists say "Electric Wire" beside 8-digit item numbers.
    contextWords: ["bank", "account", "routing", "aba", "ach", "checking", "savings"],
    // "read savings 12345678 tokens" is a cost report.
    // Units only: "account number read …" is a real one.
    excludeContext: ["tokens", "bytes", "chars", "ms", "cache"],
    category: "pii",
  },
  {
    id: "pii-us-passport",
    description: "US passport number (context-gated)",
    regex: /\b\d{9}\b/g,
    requireContext: true,
    contextWords: ["passport"],
    category: "pii",
  },
  {
    id: "pii-ssn-compact",
    description: "US Social Security Number without separators (context-gated)",
    regex: /\b(?!000|666|9\d{2})\d{3}(?!00)\d{2}(?!0000)\d{4}\b/g,
    requireContext: true,
    contextWords: ["ssn", "social security", "social_security", "tin", "taxpayer"],
    category: "pii",
  },
  {
    id: "pii-uk-nhs",
    description: "UK NHS Number (mod-11 validated, context-gated)",
    regex: /\b\d{3}[ -]?\d{3}[ -]?\d{4}\b/g,
    requireContext: true,
    contextWords: ["nhs", "nhs_number", "nhs number", "patient"],
    validate: validateUkNhs,
    category: "pii",
  },
  {
    id: "pii-uk-postcode",
    description: "UK Postcode (context-gated)",
    regex: /\b[A-Z]{1,2}\d[A-Z\d]?\s+\d[ABD-HJLNP-UW-Z]{2}\b/gi,
    requireContext: true,
    contextWords: ["postcode", "post code", "postal", "address", "uk", "london", "manchester"],
    category: "pii",
  },
  {
    id: "pii-ca-sin",
    description: "Canadian Social Insurance Number (Luhn-validated, context-gated)",
    regex: /\b\d{3}[ -]?\d{3}[ -]?\d{3}\b/g,
    requireContext: true,
    contextWords: ["sin", "social insurance", "social_insurance", "cra"],
    validate: validateCaSin,
    category: "pii",
  },
  {
    id: "pii-in-pan",
    description: "Indian Permanent Account Number (context-gated)",
    regex: /\b[A-Z]{5}\d{4}[A-Z]\b/gi,
    requireContext: true,
    contextWords: ["pan", "pan_number", "permanent account", "income tax", "aadhaar"],
    category: "pii",
  },
  {
    id: "pii-br-cpf",
    description: "Brazilian CPF (mod-11 validated, context-gated)",
    regex: /\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b/g,
    requireContext: true,
    contextWords: ["cpf", "cadastro", "contribuinte"],
    validate: validateBrCpf,
    category: "pii",
  },
  {
    id: "pii-us-aba-routing",
    description: "US ABA Routing Number (checksum-validated, context-gated)",
    regex: /\b\d{9}\b/g,
    requireContext: true,
    contextWords: ["routing", "aba", "rtn", "ach", "routing_number", "routing number"],
    validate: validateUsAbaRouting,
    category: "pii",
  },
  {
    id: "pii-passport-mrz",
    description: "ICAO 9303 Passport MRZ line 2 (checksum-validated)",
    regex: /\b[A-Z0-9<]{9}\d[A-Z<]{3}\d{7}[MF<]\d{7}[A-Z0-9<]{14}[\d<]\d\b/g,
    validate: validatePassportMrz,
    category: "pii",
  },
  // Institution account numbers are exact-prefix exact-length: no checksum
  // or context needed, and nothing else looks like them.
  {
    id: "pii-bank-account-prefix",
    description: "Bank account number (known prefix)",
    regex: /\b(?:8158|8282)(?:\d{12}|(?:[\s-]?\d{4}){3})\b/g,
    category: "pii",
  },
  {
    id: "pii-11070-identifier",
    description: "Local identifier (11070 prefix)",
    regex: /\b11070(?:\d{8}|(?:[\s-]?\d{4}){2})\b/g,
    category: "pii",
  },
  {
    id: "pii-customer-mac",
    description: "Customer modem MAC: 12-16 hex chars, no separators (context-gated)",
    regex: /\b[0-9A-F]{12,16}\b/g,
    requireContext: true,
    contextWords: [
      "mac",
      "modem",
      "cm_mac",
      "cable_modem",
      "device",
      "cpe",
      "hardware",
      "hwaddr",
      "ether",
      "nic",
      "router",
      "ont",
      "serial",
      "eth0",
      "wlan0",
    ],
    validate: (value: string) => /[A-F]/.test(value),
    category: "pii",
  },
  {
    id: "pii-customer-email",
    description: "Customer email in exported uppercase",
    regex: new RegExp(
      String.raw`\b[A-Z0-9._%+-]+@(?![A-Z0-9.-]{0,255}\.(?:TEST|INVALID|LOCALHOST|LOCAL|` +
        String.raw`EXAMPLE)\b)[A-Z0-9.-]+\.(?!(?:PNG|JPG|JPEG|GIF|WEBP|SVG|ICO|BMP|CSS|JSON|` +
        String.raw`HTML|XML|YAML|YML|PDF)\b)[A-Z]{2,}\b`,
      "g",
    ),
    category: "pii",
  },
  {
    // The shape alone is any uppercase pair around a comma, which code is
    // full of: nmcli -f NAME,TYPE, SELECT ID,EMAIL, GET,POST. The given name
    // has to be a known first name, as in pii-gazetteer-name; a customer
    // with a given name off that list is the accepted residual.
    id: "pii-customer-name",
    description: "Customer name LAST,FIRST in exported uppercase (NULL excluded)",
    regex: /\b(?![A-Z]*NULL[A-Z]*)(?:[A-Z][A-Z.'-]+,[A-Z][A-Z. -]*)\b/g,
    validate: (value: string) => {
      const given = value.slice(value.indexOf(",") + 1).split(/[ .-]/)[0] ?? "";
      return FIRST_NAMES.has(given.toLowerCase());
    },
    category: "pii",
  },
  {
    id: "pii-customer-phone",
    description: "Customer US phone (10 digits) near a phone label",
    regex: /\b\d{3}[\s.-]?\d{3}[\s.-]?\d{4}\b/g,
    requireContext: true,
    contextWords: [
      "home_phone",
      "mobile_phone",
      "business_phone",
      "call_first_phone",
      "cell_phone",
      "work_phone",
      "phone",
      "mobile",
      "cell",
      "home",
      "tel",
    ],
    category: "pii",
  },
  {
    id: "pii-customer-id",
    description: "Customer ID (13 digits) near an account/customer label",
    regex: /\b\d{13}\b/g,
    requireContext: true,
    contextWords: [
      "customer_id",
      "cu_customer_id",
      "account_number",
      "account",
      "acct",
      "customer",
      "hse",
      "cust_id",
    ],
    category: "pii",
  },
  {
    id: "pii-customer-wo",
    description: "Work/order number (14-20 digits) near a work/order label",
    regex: /\b\d{14,20}\b/g,
    requireContext: true,
    contextWords: [
      "work_order_number",
      "wo_nbr",
      "order_num",
      "woj_job_number",
      "work_order",
      "work",
      "order",
      "job",
      "wo",
      "job_number",
      "wo_number",
    ],
    category: "pii",
  },
  // A bare capitalized pair ("Lake House") is prose as often as a name,
  // so names require an identity label. Usernames and hostnames have their
  // own rules and their word-internal boundaries never match \bname here.
  {
    id: "pii-labeled-name",
    description: "Personal name behind an identity label",
    regex: new RegExp(
      String.raw`(?:\b(name)|\bfull name|\bpatient|\bcustomer|\bcontact|\battn|\bauthor|` +
        String.raw`\bsender|\brecipient|\bregistrant|\bsigner|\bfrom|\bto|` +
        String.raw`\bcc)["']?\s*[:=]\s*["']?(\p{Lu}\p{L}+(?:[ -]\p{Lu}[\p{L}.]+){1,2})`,
      "giu",
    ),
    secretGroup: 2,
    category: "pii",
    // The "i" flag makes the value pattern case-insensitive too, so a YAML
    // slug (name: design-discipline) matches on its second word. Require real
    // capitalization instead, which is what the pattern intends.
    validate: (value: string, match?: RegExpMatchArray) => {
      const words = value.split(/[ -]/);
      if (!words.every((word) => /^\p{Lu}/u.test(word))) return false;
      // A bare "name:" labels workflow steps, devices and packages ("name:
      // Checkout Repo"): only a known first name before a non-common word.
      if (match?.[1] === undefined) return true;
      return (
        FIRST_NAMES.has(words[0]!.toLowerCase()) &&
        !COMMON_SECOND_WORDS.has((words[1] ?? "").toLowerCase())
      );
    },
  },
  // Titles are nearly unambiguous person markers: no prose shape looks
  // like "Dr Smith". Case-sensitive on purpose (lowercase "dr jones" is
  // informal enough to miss). Residual: "Dr Pepper" fires. No clean
  // exclusion exists, and fail-closed beats clever here.
  {
    id: "pii-titled-name",
    description: "Personal name behind a title (Mr/Mrs/Ms/Dr/Prof)",
    regex: new RegExp(
      String.raw`(?:\bMr\.?|\bMrs\.?|\bMs\.?|\bMiss\b|\bDr\.?|\bProf\.?|\b(?:MR|MRS|MS` +
        String.raw`|DR|PROF)\.)\s+([A-Z][A-Za-z]{1` +
        String.raw`,24}(?:[ -][A-Z][A-Za-z'.-]{0,28}[A-Za-z]){0,2})`,
      "g",
    ),
    secretGroup: 1,
    category: "pii",
  },
  // Freeform names with no label at all ("Marie Dubois called yesterday").
  // Shape is a generic 2-3 capitalized-word run. FIRST_NAMES membership on
  // the first word is the gate, so "Lake House" and "White House" stay
  // untouched while real given names fire. Dual-use words that are also
  // common names (Mark, Bill, Grace, Art) fire on prose uses too
  // ("Grace Period"): accepted residual, documented in first-names.ts.
  // Single-word names ("Madonna") stay out: any word could be one.
  {
    id: "pii-gazetteer-name",
    description: "Personal name starting with a gazetteer first name",
    regex: new RegExp(
      String.raw`\b([A-Z][A-Za-z]{1,24}(?:[ -][A-Z][A-Za-z'.-]{1,29}){0,1}(?:[ -][A-Z][A-Za` +
        String.raw`-z'.-]{0,28}[A-Za-z]))(?![A-Za-z'.-]*\+)`,
      "g",
    ),
    category: "pii",
    validate: (value: string) => {
      if (!FIRST_NAMES.has(value.split(/[ -]/)[0]!.toLowerCase())) return false;
      // A last word ending in a known extension is a file name ("Read
      // README.md", "Open Main.ts"), never a surname.
      const ext = /\.([a-z0-9]+)$/.exec(value)?.[1];
      if (ext !== undefined && FILE_EXTENSIONS.has(ext)) return false;
      // "press" is a gazetteer name, so the pair shape alone also matches UI
      // key names and chords. The pattern rejects key chords that carry a "+".
      // The second word catches the rest. Split on non-letters so "Ctrl+Tab"
      // still yields "ctrl".
      const words = value.split(/[^A-Za-z]+/).filter(Boolean);
      const second = (words[1] ?? "").toLowerCase();
      // An acronym after the name is a term ("Emit ANSI", "Cap JSON").
      if (/^[A-Z]{2,4}$/.test(words[1] ?? "")) return false;
      if (PLACEHOLDER_PEOPLE.has(`${words[0]} ${words[1]}`.toLowerCase())) return false;
      // A dual-use name before an ordinary word is a phrase ("Mark Done").
      return !KEY_WORDS.has(second) && !COMMON_SECOND_WORDS.has(second);
    },
  },
  // Street addresses carry their own suffix vocabulary, so the shape is
  // precise without context words: the match must terminate on a suffix,
  // which bare "2 Road" prose never does.
  // Coordinates are only meaningful as pairs. Bare integer pairs ("5, 6")
  // are lists far more often than locations, so decimals are required
  // unless direction letters or degree marks say otherwise. Ranges kill
  // versions and dates that survive the shape.
  {
    // pii-geo-decimal wants the two numbers side by side, and a label without a
    // colon is no column. One alone is a latency in milliseconds.
    id: "pii-geo-labeled-lat",
    description: "Latitude in a labelled pair",
    regex: new RegExp(`${LATITUDE}(?=${TO_LONGITUDE}-?\\d)`, "gi"),
    secretGroup: 1,
    category: "pii",
  },
  {
    id: "pii-geo-labeled-lon",
    description: "Longitude in a labelled pair",
    regex: new RegExp(
      `${LATITUDE}${TO_LONGITUDE}`.replace("(-?", "(?:-?") + String.raw`(-?\d{1,3}\.\d{2,15})`,
      "gi",
    ),
    secretGroup: 1,
    category: "pii",
  },
  {
    id: "pii-geo-decimal",
    description: "Lat/long decimal pair",
    // Not inside a longer run of numbers: SVG path data and colour triples
    // ({0.313725, 0.478431, 0.721569}) are not locations.
    regex: new RegExp(
      String.raw`(?<![\d.][\s,;]*-?)\b(-?\d{1,3}(?:\.\d+)?)(?:\s*°)?(?:\s*([NS]))?[\s,;]+` +
        String.raw`(-?\d{1,3}(?:\.\d+)?)(?:\s*°)?(?:\s*([EW]))?\b` +
        String.raw`(?![\s,;]*-?\.?\d)`,
      "gi",
    ),
    excludeContext: [
      "rgb",
      "rgba",
      "hsl",
      "hsla",
      "color",
      "colour",
      "scale",
      "matrix",
      "vector",
      "vec2",
      "vec3",
      "padding",
      "margin",
      "width",
      "height",
      "bezier",
      "viewbox",
      "transform",
      "translate",
      "ratio",
      "alpha",
      "opacity",
      "weight",
      "bias",
      "score",
      "loss",
      "epoch",
      "latency",
      "p50",
      "p95",
      "p99",
    ],
    validate: (value: string) => {
      const match =
        /^(-?\d{1,3}(?:\.\d+)?)\s*°?\s*([NS])?[\s,;]+(-?\d{1,3}(?:\.\d+)?)\s*°?\s*([EW])?$/i.exec(
          value,
        );
      if (!match) return false;
      const [, latRaw = "", ns, lonRaw = "", ew] = match;
      // Either order: GeoJSON and most APIs write longitude first.
      const [a, b] = [Math.abs(Number(latRaw)), Math.abs(Number(lonRaw))];
      if (!((a <= 90 && b <= 180) || (b <= 90 && a <= 180))) return false;
      // Three decimals at least, about a street block: shorter pairs are
      // arithmetic and constants ("/1.055, 2.4"), not a location.
      const frac = (part: string): boolean => /\.\d{3,}$/.test(part);
      const marked = value.includes("°") || ns !== undefined || ew !== undefined;
      return (
        (frac(latRaw) && frac(lonRaw)) ||
        (marked && (frac(latRaw) || frac(lonRaw) || (!!ns && !!ew)))
      );
    },
    category: "pii",
  },
  // GeoJSON positions carry an altitude ([lon, lat, alt]), which the pair
  // rule's no-run-of-numbers guard excludes. Brackets and four or more
  // decimals on both coordinates keep it from vectors and colours.
  {
    id: "pii-geo-geojson",
    description: "GeoJSON position with altitude",
    regex: /\[\s*((-?\d{1,3}\.\d{4,})\s*,\s*(-?\d{1,2}\.\d{4,}))\s*,\s*-?\d+(?:\.\d+)?\s*\]/g,
    secretGroup: 1,
    validate: (value: string) => {
      const [lon, lat] = value.split(",").map((part) => Math.abs(Number(part)));
      return lon! <= 180 && lat! <= 90;
    },
    category: "pii",
  },
  {
    id: "pii-geo-dms",
    description: "Lat/long degrees-minutes-seconds",
    regex: new RegExp(
      String.raw`\b\d{1,3}°\s*\d{1,2}(?:\.\d+)?'\s*\d{1,2}(?:\.\d+)?"\s*[NS]\s*,?\s*\d{1,3}` +
        String.raw`°\s*\d{1,2}(?:\.\d+)?'\s*\d{1,2}(?:\.\d+)?"\s*[EW]\b`,
      "gi",
    ),
    category: "pii",
  },
  // The same values typed in an unusual case. Each is narrower than its
  // sibling above, so that prose and code in that case stay as written.
  {
    id: "pii-labeled-name-lowercase",
    description: "Personal name in lowercase behind a full-name label",
    regex:
      /\bfull name["']?\s*[:=]\s*["']?([a-z]{2,24} [a-z]{2,24})(?=["'.,;]?[ \t]*(?:\r|\n|$))/gi,
    secretGroup: 1,
    validate: (value: string) =>
      value === value.toLowerCase() &&
      !value.split(" ").some((word) => /^(?:the|a|an|of|is|not|your|their|and|or)$/.test(word)),
    category: "pii",
  },
  {
    id: "pii-titled-name-lowercase",
    description: "Personal name in lowercase behind a dotted title",
    regex: /\b(?:mr|mrs|ms|dr|prof)\. ([a-z]{2,24} [a-z]{2,24})\b/g,
    secretGroup: 1,
    validate: (value: string) => {
      const [first, second] = value.split(" ");
      // "ask the dr. will know": a first name that is also a verb.
      if (/^(?:will|may|can|would|could|should|must|might)$/.test(first!)) return false;
      return FIRST_NAMES.has(first!) && !COMMON_SECOND_WORDS.has(second!);
    },
    category: "pii",
  },
  {
    id: "pii-street-address-any-case",
    description: "Street address written in one case",
    regex: new RegExp(
      String.raw`\b\d{2,5} (?:[a-z]{3,24} ){1,2}(?:street|avenue|road|boulevard)` +
        String.raw`(?=["'.,;]?[ \t]*(?:\r|\n|$))`,
      "gi",
    ),
    validate: (value: string) =>
      (value === value.toLowerCase() || value === value.toUpperCase()) &&
      !/ (?:the|a|an|of|in|on|per|to|for) /i.test(value),
    category: "pii",
  },
  {
    // No leading zero: `005B LEFT SQUARE BRACKET` is a Unicode name.
    id: "pii-street-address-capitals",
    description: "US street address in capitals, with its unit",
    regex: new RegExp(
      String.raw`(?<![\w.-])[1-9]\d{0,4}[A-Z]? ${CAPITALS_STREET}` +
        String.raw`(?:,? ${CAPITALS_UNIT}[A-Z0-9-]{1,6}\b){0,2}`,
      "g",
    ),
    validate: capitalsStreet,
    category: "pii",
  },
  {
    // No house number, so only beside a unit, in the same or the next column,
    // or behind a label. A number masked as `#` counts as a unit's.
    id: "pii-street-capitals-unnumbered",
    description: "US street name in capitals beside a unit or an address label",
    regex: new RegExp(
      String.raw`(?<![\w.-])${CAPITALS_STREET}` +
        String.raw`(?=[ ,|'"]{1,6}${CAPITALS_UNIT}(?:#|\d|[A-Z]\d|[A-Z]\b))|` +
        String.raw`(?<=\b(?:[Ss]treet|STREET|[Aa]ddress|ADDRESS|[Aa]ddr|ADDR)["']?[:=] ?["']?)` +
        CAPITALS_STREET,
      "g",
    ),
    validate: capitalsStreet,
    category: "pii",
  },
  {
    // Alone, only a suffix that means little else. LN, DR, CT and ST are also a
    // logarithm, a doctor, a scan and a saint, so those need a cell or a line
    // to themselves; PL, WAY and SQUARE stay out ("LAST PL", "NO WAY").
    id: "pii-street-capitals-alone",
    description: "US street name in capitals on its own",
    regex: new RegExp(
      String.raw`(?<![\w.-])${CAPITALS_LONE_WORDS}(?:STREET|AVENUE|AVE|ROAD|RD|BOULEVARD|BLVD|` +
        String.raw`LANE|PARKWAY|PKWY|TERRACE|HIGHWAY|HWY|TURNPIKE|TPKE|FREEWAY|FWY|EXPRESSWAY|` +
        String.raw`EXPY|CIR)\b(?![-_])|` +
        // The first letter before the look back: tried at each space of a long
        // run, that took seconds.
        String.raw`(?=[A-Z0-9])(?<=^[ \t]*|["'|,\t] ?)${CAPITALS_LONE_WORDS}(?:LN|DR|CT|ST)` +
        String.raw`(?=[ \t]*(?:\r?$|["'|,\t]))`,
      "gm",
    ),
    validate: capitalsStreet,
    category: "pii",
  },
  {
    // The name in one column, its suffix and unit in the next.
    id: "pii-street-capitals-split",
    description: "US street name in capitals split from its suffix by a column",
    regex: new RegExp(
      String.raw`(?<![\w.-])[A-Z0-9](?:[A-Z0-9.'-]{0,22}[A-Z0-9.])?` +
        String.raw`(?: [A-Z0-9](?:[A-Z0-9.'-]{0,22}[A-Z0-9.])?){0,3}` +
        String.raw`(?=["']? ?[|,\t] ?["']?${CAPITALS_SUFFIX} ${CAPITALS_UNIT}` +
        String.raw`(?:#|\d|[A-Z]\d|[A-Z]\b))`,
      "g",
    ),
    validate: capitalsStreet,
    category: "pii",
  },
  {
    // A whole line, no underscore: `USER: MAX_RETRIES` is a constant.
    id: "pii-labeled-user-capitals",
    description: "Username in capitals on a USERNAME line",
    regex: /^[ \t]*USERNAME:[ \t]*([A-Z][A-Z0-9.-]{2,31})[ \t]*\r?$/gm,
    secretGroup: 1,
    validate: (value: string) => {
      const lower = value.toLowerCase();
      return (
        !PLACEHOLDER_NAMES.test(lower) &&
        !TYPE_NAMES.test(lower) &&
        !/^(?:required|optional|string|null|none|admin|root|user|name|invalid|missing)$/.test(lower)
      );
    },
    category: "pii",
  },
  {
    // A digit sets a machine's name apart from a variable such as `get_host`.
    id: "pii-labeled-host-suffixed",
    description: "Hostname with a suffix after an underscore",
    regex: /\bhostname["']?\s*[:=]\s*["']?([a-z]{2,32}\d{1,4})(?=_[a-z])/gi,
    secretGroup: 1,
    category: "pii",
  },
  {
    id: "pii-street-address",
    // Spaces only: a tab or line break is a column or row edge (a date
    // year, a newline, then "St. Patrick's Day" read as an address).
    description: "US street address",
    regex: new RegExp(
      String.raw`\b\d{1,5}[A-Za-z]?[^\S\t\r\n]+[A-Za-z0-9][\w.'-]*` +
        String.raw`(?:[^\S\t\r\n]+[A-Za-z0-9][\w.'-]*){0,3}[^\S\t\r\n]+` +
        String.raw`(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|` +
        String.raw`Circle|Cir|Parkway|Pkwy|Terrace|Ter|Place|Pl|Plaza|Plz|Way|Trail|Trl|` +
        String.raw`Highway|Hwy|Alley|Aly|Turnpike|Tpke|Freeway|Fwy|Expressway|Expy|` +
        String.raw`Crossing|Xing|Heights|Hts|Landing|Lndg|Square|Sq)(?:\.(?![A-Za-z0-9]))?` +
        String.raw`(?:,?[^\S\t\r\n]+(?:Apt|Apartment|Suite|Ste|Unit|Bldg|Floor|Fl|#)\.?` +
        String.raw`[^\S\t\r\n]*[A-Za-z0-9-]+)?\b`,
      "g",
    ),
    category: "pii",
  },
  {
    id: "pii-po-box",
    description: "US Post Office Box",
    regex: /\bP\.?\s*O\.?\s+Box\s+\d{1,6}\b/gi,
    category: "pii",
  },
  {
    id: "pii-user-at-host",
    description: "Username in user@host address (generic)",
    // The host must contain a letter and must not be a version pin or a
    // release tag: npm `repo@v1` / `bar@1.0.0`, `npx create-app@latest`,
    // `image@sha256:…`. Branch-like refs (main, master, edge, head) are
    // hostnames too, so they are skipped only in the `org/name@` form,
    // which the lookbehind already excludes: `go install …/cmd/tool@latest`,
    // `uses: actions/checkout@main`, `image@sha256:…`. An `org/name@` is a
    // package or action, never a login. Reserved example domains, as in
    // pii-email: test fixtures, whose usernames would be learned. A hex
    // address is a symbol's location (Ghidra's `table@0x836a824`), and the
    // learned "username" then masked a plain word in every later message.
    regex: new RegExp(
      String.raw`(?<![A-Za-z0-9_.-]\/)(?<![A-Za-z0-9_.-])([a-z_][a-z0-9_.-]{0,30}[a-z0-9_-]?)@` +
        String.raw`(?![Vv]?\d+(\.\d+)*\b)(?!0x[0-9a-f]+\b)` +
        String.raw`(?!(?:latest|stable|next|nightly|beta|alpha|canary)\b)(?!sha\d+:)` +
        String.raw`(?!example\.(?:com|net|org|edu)\b)(?!openssh\.com\b)(?!libssh\.org\b)` +
        String.raw`(?![A-Za-z0-9.-]{0,255}\.(?:test|invalid|example|localhost)\b)` +
        String.raw`(?!localhost\b)(?=[A-Za-z0-9.-]*[A-Za-z])`,
      "gi",
    ),
    secretGroup: 1,
    // Under three characters is a loop variable or a format verb (`%x@%s`),
    // and one learned letter would be masked in every later `-x` and `%x`.
    validate: (value: string) => value.length >= 3 && !PLACEHOLDER_NAMES.test(value),
    category: "pii",
  },
  {
    id: "pii-labeled-user",
    description: "Username in labeled assignment (generic)",
    // The value ends the phrase: `user: recursive delete` is prose and
    // `user = await createUser()` is code, as is any other unquoted
    // expression (see codeAssignment).
    regex: new RegExp(
      String.raw`(?:\buser(?:name)?|\blogin|` +
        String.raw`\bowner)["']?\s*[:=]\s*["']?([A-Za-z0-9._-]{2,31}[A-Za-z0-9.` +
        String.raw`-])(?!_*[A-Za-z0-9.-]|` +
        String.raw`[ \t]+[A-Za-z(])`,
      "gi",
    ),
    secretGroup: 1,
    // Common username syntax: lowercase POSIX-style. This keeps display
    // names ("Jane") and booleans out without a per-word denylist. Digits
    // alone are an id, not a login (`owner: 1000`, `user=501`; useradd takes
    // no all-numeric name): one 3-digit number read as a username was given a
    // stand-in, a model later wrote that stand-in as a plain number, and from
    // then on every copy of the number was swapped, in line numbers, sizes
    // and arithmetic, both ways.
    validate: (value: string, match?: RegExpMatchArray) =>
      /^[a-z0-9._][a-z0-9._-]*$/.test(value) &&
      !/^\d+$/.test(value) &&
      !codeAssignment(match) &&
      !/^(?:true|false|null|none|yes|no|on|off|test|demo|example|sample|default)$/.test(value) &&
      !PLACEHOLDER_NAMES.test(value) &&
      !TYPE_NAMES.test(value),
    category: "pii",
  },
  {
    id: "pii-labeled-host",
    description: "Hostname in labeled assignment (generic, single-label)",
    // Single-label values only: a dotted public name (HostName github.com)
    // is public knowledge, not PII, and the trailing guard stops the match
    // from firing on its first label. Internal FQDNs are already covered
    // by pii-internal-host regardless of label. A value followed by a word
    // is prose (`a via host: the endpoint`) unless that word is the next key
    // (`host=db1 user=app`): a matched word is masked everywhere after it.
    regex: new RegExp(
      String.raw`(?:\bhost(?:name)?|\bserver|\bmachine)["']?\s*[:=]\s*["']?([A-Za-z0-9]` +
        String.raw`[A-Za-z0-9-]{0,61}[A-Za-z0-9])(?![A-Za-z0-9\-(<\[]|\.\w|_+\w)` +
        String.raw`(?![ \t]+[A-Za-z](?![\w.-]*\s*[:=]))`,
      "gi",
    ),
    secretGroup: 1,
    // Two-character minimum drops Nix lambda params (`host: u:`). The stem
    // list drops English contractions (`host: don't`) and bare references,
    // TYPE_NAMES drops annotations, and the `<` / `[` guard drops generics.
    // Digits alone are a port or a count (`server: 8080`, `machine: 12`), as
    // in pii-labeled-user.
    validate: (value: string, match?: RegExpMatchArray) =>
      !/^\d+$/.test(value) &&
      !TYPE_NAMES.test(value) &&
      !HOST_STEMS.test(value) &&
      !PROGRAM_NAMES.test(value) &&
      !PLACEHOLDER_NAMES.test(value) &&
      !codeAssignment(match),
    category: "pii",
  },
];

for (const local of LOCAL_RULES) local.regex = ensureIndices(local.regex);

export function applyUserOverrides(base: Rule[], userConfigs: RuleConfig[]): Rule[] {
  const compiled: Rule[] = [];
  for (const rc of userConfigs) {
    try {
      const rule = compileRule(rc);
      if (rule.id.startsWith(INVENTORY_ID_PREFIX)) throw new Error("reserved inventory id");
      if (base.find((original) => original.id === rule.id)?.validate && !rule.validate)
        throw new Error("override drops validator");
      compiled.push(rule);
    } catch (e) {
      process.stderr.write("ithildin: invalid user rule rejected (details withheld)\n");
    }
  }
  const byId = new Map<string, Rule>();
  for (const rule of compiled) {
    if (byId.has(rule.id)) {
      process.stderr.write("ithildin: duplicate user rule id — using the last valid definition\n");
    }
    byId.set(rule.id, rule);
  }
  // An override that dropped a validator was rejected above: validation is
  // never silently disabled.
  for (const original of base) {
    const override = byId.get(original.id);
    assert(!override || !original.validate || override.validate, "override keeps validator");
  }
  return base.filter((r) => !byId.has(r.id)).concat(Array.from(byId.values()));
}

function dedupeByIdLastWins(rules: Rule[]): Rule[] {
  const byId = new Map<string, Rule>();
  for (const rule of rules) byId.set(rule.id, rule);
  return Array.from(byId.values());
}

// Required literal substrings for built-in rules whose regex cannot match
// without at least one of them. Checked with indexOf before vm.runInThisContext.
// Attached only to the built-in rule objects before applyUserOverrides, so a
// user override replaces the rule without inheriting a stale prefilter.
const BUILTIN_PREFILTERS: Readonly<Record<string, readonly string[]>> = {
  "gcp-api-key": ["AIza"],
  "private-key": ["-----BEGIN "],
  "github-pat": ["gh"],
  "github-fine-grained": ["github_pat_"],
  "gitlab-pat": ["gl", "GR1348941"],
  "npm-token": ["npm_"],
  "slack-token": ["xox", "xapp-", "xwfp-"],
  "slack-webhook": ["hooks.slack.com/services/"],
  "discord-webhook": ["/api/webhooks/"],
  "telegram-bot-token": [":AA"],
  "sendgrid-key": ["SG."],
  "mailgun-key": ["key-"],
  "mailchimp-key": ["-us"],
  "stripe-secret-key": ["sk_live_", "sk_test_", "sk_org_", "whsec_"],
  "stripe-restricted-key": ["rk_live_", "rk_test_"],
  "openai-key": ["sk-"],
  "openai-project-key": ["sk-proj-"],
  "openai-service-key": ["sk-svcacct-", "sk-admin-", "sk-None-"],
  "anthropic-key": ["sk-ant-"],
  "replicate-token": ["r8_"],
  "huggingface-token": ["hf_", "api_org_"],
  "groq-key": ["gsk_"],
  "openrouter-key": ["sk-or-v1-"],
  "xai-key": ["xai-"],
  "perplexity-key": ["pplx-"],
  "digitalocean-pat": ["_v1_"],
  "square-access-token": ["EAAA", "sq0atp-", "sq0csp-"],
  "mapbox-token": [".eyJ"],
  "sentry-user-token": ["sntryu_"],
  "sentry-org-token": ["sntrys_"],
  "atlassian-token": ["ATATT3"],
  "linear-key": ["lin_api_"],
  "postman-key": ["PMAK-"],
  "supabase-key": ["sbp_"],
  jwt: ["eyJ"],
  "azure-storage-key": ["AccountKey="],
  "azure-sas-key": ["SharedAccessKey="],
  "azure-sas-url": ["&sig="],
  "flyio-token": ["fo1_", "fm1a_", "fm1r_", "fm2_"],
  "databricks-token": ["dapi"],
  "vault-token": ["hvs.", "hvb."],
  "shopify-token": ["shp"],
  "doppler-token": ["dp."],
  "grafana-token": ["glc_", "glsa_"],
  "notion-token": ["ntn_", "secret_"],
  "google-oauth-secret": ["GOCSPX-"],
  "google-oauth": ["ya29."],
  "private-key-base64": ["LS0tLS1CRUdJTi", "0tLS0tQkVHSU4g", "tLS0tLUJFR0lOI"],
  "docker-hub-pat": ["dckr_pat_"],
  "pypi-upload": ["pypi-"],
  "aws-session-token": ["IQoJb3JpZ2luX2Vj", "FwoGZXIvYXdz"],
  "gcp-oauth-refresh": ["1//"],
  "cloudflare-token": ["v1.0-", "cfat_"],
  "terraform-cloud-token": [".atlasv1."],
  "onepassword-token": ["ops_eyJ", "A3-"],
  "modern-saas-tokens": [
    "vcp_",
    "vck_",
    "nfp_",
    "rnd_",
    "re_",
    "phc_",
    "phx_",
    "pscale_",
    "napi_",
    "figd_",
    "pul-",
    "rubygems_",
    "xkeysib-",
  ],
  "aws-sigv4": ["aws4-hmac-sha256", "x-amz-security-token="],
  "nostr-nsec": ["nsec1"],
  "putty-private-key": ["PuTTY-User-Key-File-"],
  "wireguard-key": ["privatekey", "presharedkey"],
  "tailscale-key": ["tskey-"],
  "age-secret-key": ["AGE-SECRET-KEY-1"],
  "totp-uri": ["otpauth://"],
  "basic-auth-header": ["basic"],
  "encoded-login": ["auth"],
  "url-basic-auth": ["://"],
  "url-scheme-password": ["://"],
  "connection-string": ["://"],
  "pii-postal-jp": ["\u3012"],
  "pii-11070-identifier": ["11070"],
  "pii-bank-account-prefix": ["8158", "8282"],
  "pii-s3-bucket": ["s3://", "S3://"],
  "pii-s3-bucket-capitals": ["S3://"],
  "pii-s3-bucket-host": [".s3"],
  "pii-po-box": ["box"],
  "pii-email": ["@"],
  "pii-customer-email": ["@"],
  "pii-user-at-host": ["@"],
  "eth-address": ["0x"],
  "pii-ipv4": ["10.", "172.", "192.168."],
  "pii-tailscale-ip": ["100."],
  "pii-ipv6": [":"],
  "pii-ipv6-private": [":"],
  "pii-mac": [":", "-"],
  bearer: ["bearer"],
  "password-hash": ["$"],
  "credential-xml-element": ["</"],
  "credential-xml-setting": ["value="],
  "powershell-plaintext-securestring": ["convertto-securestring"],
  "redis-auth": ["AUTH", "redis-cli"],
  "mysql-password": ["mysql", "mariadb"],
  "command-password": ["sshpass", "nmcli"],
  "pii-ipv4-public-log": [" port ", "\tport", "inet", "an ", "::ffff:", '] "'],
  "pii-ipv6-public": [":"],
  "pii-home-user": ["/home/", "/users/", "users\\"],
  "pii-internal-host-domain": [".corp.", ".internal.", ".intranet.", ".lan.", ".intra."],
  "pii-cloud-host": ["ec2-", "ip-"],
  "pii-prompt-host": ["@"],
  "pii-ssh-host": ["@"],
  "pii-ssid-line": ["SSID", "ssid="],
  "pii-ssid-inline": ["SSID:"],
  "pii-ssid-connect": ["nmcli"],
  "pii-geo-labeled-lat": ["lat"],
  "pii-geo-labeled-lon": ["lat"],
};

function attachBuiltinPrefilters(rules: Rule[]): Rule[] {
  for (const rule of rules) {
    const raw = BUILTIN_PREFILTERS[rule.id];
    if (!raw) continue;
    const ignoreCase = rule.regex.ignoreCase;
    rule.prefilters = {
      needles: ignoreCase ? raw.map((needle) => needle.toLowerCase()) : raw,
      ignoreCase,
    };
  }
  return rules;
}

const __defaultRules = buildRules();
const __userRuleConfigs: RuleConfig[] = [...pendingUserRuleConfigs];
const __inventoryRules: Rule[] = compileInventoryList([...pendingInventoryEntries]);
const __generalizeRules: Rule[] = compileGeneralizeList([
  ...pendingGeneralizeEntries,
  ...generalizeList(readConfigFile(GENERALIZE_PATH, "generalize file")),
]);
// A local rule with the same id as a default replaces it (previously both
// ran and reported the same occurrence twice).
export const RULES: Rule[] = applyUserOverrides(
  attachBuiltinPrefilters(dedupeByIdLastWins(__defaultRules.concat(LOCAL_RULES))),
  __userRuleConfigs,
).concat(__inventoryRules, __generalizeRules);

// Session-start identity rules. Kept off RULES so budget tests can splice the
// built-in list without inheriting the host's username, and so shutdown can
// drop them without rewriting user config.
let runtimeInventoryRules: Rule[] = [];

export function setRuntimeInventory(entries: InventoryEntry[]): void {
  // The active rule list is part of every cached window's identity.
  invalidateWindowCache();
  if (entries.length === 0) {
    runtimeInventoryRules = [];
    return;
  }
  const existing = new Set(RULES.map((r) => `${r.regex.source}\0${r.regex.flags}`));
  const existingIds = new Set(RULES.map((r) => r.id));
  const compiled: Rule[] = [];
  for (const entry of entries) {
    try {
      const rule = compileInventoryEntry(entry);
      const key = `${rule.regex.source}\0${rule.regex.flags}`;
      if (existingIds.has(rule.id) || existing.has(key)) continue;
      existing.add(key);
      existingIds.add(rule.id);
      compiled.push(rule);
    } catch {
      process.stderr.write(
        "ithildin: invalid runtime inventory entry rejected (details withheld)\n",
      );
    }
  }
  runtimeInventoryRules = compiled;
}

// ITHILDIN_ALIASES wins over the config file.
export function aliasStyle(): "stand-ins" | "tokens" {
  const env = setting("ALIASES");
  if (env === "tokens" || env === "stand-ins") return env;
  return configuredAliases;
}

// Custom stand-in label for a rule id, when its config set one.
export function ruleAliasLabel(ruleId: string): string | undefined {
  return ruleById(ruleId)?.label;
}

export function ruleGeneralization(ruleId: string): string | undefined {
  return ruleId.startsWith(GENERALIZE_ID_PREFIX) ? ruleById(ruleId)?.generalize : undefined;
}

export function isPromptOnlyRule(ruleId: string): boolean {
  return ruleId.startsWith(GENERALIZE_ID_PREFIX) && ruleById(ruleId)?.generalizeScope === "prompts";
}

// `caseSensitive` and `token` say how the rule matches the literal: whether
// case counts, and whether it needs a Unicode word boundary on both sides.
export function inventoryLiterals(): Array<{
  ruleId: string;
  literal: string;
  label?: string | undefined;
  caseSensitive: boolean;
  token: boolean;
}> {
  return activeRules().flatMap((rule) =>
    rule.inventoryLiteral === undefined
      ? []
      : [
          {
            ruleId: rule.id,
            literal: rule.inventoryLiteral,
            label: rule.label,
            caseSensitive: !rule.regex.flags.includes("i"),
            token: rule.regex.source.startsWith("(?<![\\p{L}"),
          },
        ],
  );
}

// The value an inventory match stands for. A spaced-out match is longer than
// its literal and takes the literal's stand-in, so both spellings of one
// value read as the same thing and swap back to the real value.
export function inventoryStandInValue(ruleId: string, value: string): string {
  const literal = ruleById(ruleId)?.inventoryLiteral;
  return literal === undefined || value.length === literal.length ? value : literal;
}

export function aliasLabels(): string[] {
  return activeRules().flatMap((rule) => (rule.label === undefined ? [] : [rule.label]));
}

// The built-in rules and the inventory's, built once and kept until either
// list changes. These are asked per finding (a rule's label, its
// generalization), and building the list and searching it each time cost
// half a second a request on a body with 20,000 findings (proxy/sim). RULES is
// changed in place only by tests, which push, splice and restore it: its
// length and its ends tell a change.
let active:
  | {
      rules: Rule[];
      byId: Map<string, Rule>;
      inventory: Rule[];
      length: number;
      first: Rule | undefined;
      last: Rule | undefined;
    }
  | undefined;

// Bumped each time the list is built again, so a result kept from an older
// list (core.ts redactText) is not reused under a newer one.
let revision = 0;

export function rulesRevision(): number {
  activeList();
  return revision;
}

function activeList(): NonNullable<typeof active> {
  const kept = active;
  if (
    kept &&
    kept.inventory === runtimeInventoryRules &&
    kept.length === RULES.length &&
    kept.first === RULES[0] &&
    kept.last === RULES.at(-1)
  )
    return kept;
  const rules = RULES.concat(runtimeInventoryRules);
  revision++;
  const byId = new Map<string, Rule>();
  // The first rule with an id wins, as a search of the list found it.
  for (const rule of rules) if (!byId.has(rule.id)) byId.set(rule.id, rule);
  active = {
    rules,
    byId,
    inventory: runtimeInventoryRules,
    length: RULES.length,
    first: RULES[0],
    last: RULES.at(-1),
  };
  return active;
}

function activeRules(): Rule[] {
  return activeList().rules;
}

function ruleById(id: string): Rule | undefined {
  return activeList().byId.get(id);
}

// Enough of a value to say which one was found, and no more.
//
// The block reason is written to stderr, which is where Claude reads it, so
// whatever is shown here reaches the API that the block exists to keep it from.
// Four characters at each end returned eight of a nine-character password.
// A quarter of the value, capped at four per end.
export function redact(str: string): string {
  // Code points, not code units. Slicing by unit cuts a surrogate pair in half
  // and writes a lone surrogate to the terminal, which is neither the character
  // nor a redaction of it.
  const characters = [...str];
  const shown = Math.min(4, Math.floor(characters.length / 8));
  if (shown === 0) return "****";
  const head = characters.slice(0, shown).join("");
  const tail = characters.slice(-shown).join("");
  return `${head}****${tail}`;
}

// Default envelope for one hook invocation, in milliseconds. A rule that
// backtracks badly takes minutes on a megabyte, and the check sits between
// rules because a single `matchAll` cannot be interrupted. The patterns that
// did that are bounded. This catches the next one of that shape before it
// repeats.
//
// Pi runs extension handlers inline and has no watchdog (dist/core/extensions/
// runner.js awaits handlers directly). The bound is user-perceived latency,
// not a kill. Too small a value fails closed and omits text a multi-megabyte
// payload cannot finish. Too large a value stalls the turn. 30s covers a cold
// multi-megabyte session, and the window cache below makes the next request
// cheap. Override with ITHILDIN_SCAN_BUDGET_MS or the user config's
// `scanBudgetMs` (env wins).
export const DEFAULT_SCAN_BUDGET_MS = 30_000;

// buildRules sets this from the env or the config before the first hook.
// Tests can also set it.
let activeScanBudgetMs = configuredScanBudgetMs ?? DEFAULT_SCAN_BUDGET_MS;

// `null` restores the default.
export function setScanBudgetMs(totalMs: number | null): void {
  activeScanBudgetMs = totalMs === null ? DEFAULT_SCAN_BUDGET_MS : Math.max(1, Math.floor(totalMs));
}

export function currentScanBudgetMs(): number {
  return activeScanBudgetMs;
}

export class ScanBudgetExceeded extends Error {
  constructor(ruleId: string, elapsed: number) {
    super(`the scan passed ${activeScanBudgetMs}ms (${elapsed}ms at rule "${ruleId}")`);
    this.name = "ScanBudgetExceeded";
  }
}

// The budget belongs to the hook invocation, not to one `scan()` call. A single
// call is a small part of the work: `scanEnvironment` scans once per variable,
// a file is scanned at both ends, and `Object.keys(process.env)` sets the
// multiplier. Per call, each stays inside the budget while the total runs past
// what one hook should spend.
//
// Set once by each hook entry point. Left unset, every call gets the full
// budget, which is what the test suite needs.
let deadline: number | null = null;

// `null` clears it, which is the state a process starts in.
export function beginScanBudget(totalMs: number | null = activeScanBudgetMs): void {
  deadline = totalMs === null ? null : Date.now() + totalMs;
}

// Share one deadline across all strings in a synchronous hook, restoring any
// outer deadline even on failure. Nested sanitizers cannot replenish a budget.
export function withScanBudget<T>(work: () => T, totalMs = activeScanBudgetMs): T {
  const previous = deadline;
  deadline = Math.min(previous ?? Infinity, Date.now() + totalMs);
  try {
    return work();
  } finally {
    deadline = previous;
  }
}

// What is left of the budget, or the whole of it when none was begun.
export function assertScanBudget(): void {
  if (remainingBudget() <= 0) throw new ScanBudgetExceeded("document/render", activeScanBudgetMs);
}

function remainingBudget(): number {
  return deadline === null ? activeScanBudgetMs : deadline - Date.now();
}

// The between-rule check below cannot interrupt a single `matchAll`, and one
// rule from a user config is enough to hang the hook. A V8-side timeout does
// interrupt a running match. Measured at 0.06ms per call, against a scan that
// costs hundreds of times that.
const SCAN_SLOT = "__ithildinScan";
const HARD_LIMIT_SLACK_MS = 2_000;

// `limitMs` bounds this call so it cannot overshoot what the invocation has
// left. Without it a single call could run the full hard limit past a deadline
// that was already spent.
function runInterruptibly<T>(work: () => T, limitMs: number): T {
  const slots = globalThis as unknown as Record<string, unknown>;
  slots[SCAN_SLOT] = work;
  try {
    return vm.runInThisContext(`globalThis.${SCAN_SLOT}()`, {
      timeout: Math.max(1, Math.floor(limitMs)),
      displayErrors: false,
    }) as T;
  } catch (error) {
    if (error instanceof Error && error.message.includes("timed out"))
      throw new ScanBudgetExceeded("a single rule", limitMs);
    throw error;
  } finally {
    delete slots[SCAN_SLOT];
  }
}

export function scan(
  text: string,
  categories: ReadonlySet<Category> = ALL_CATEGORIES,
): LocatedFinding[] {
  const remaining = remainingBudget();
  if (remaining <= 0) throw new ScanBudgetExceeded("this call's total", activeScanBudgetMs);
  return runInterruptibly(
    () => scanUninterrupted(text, categories, remaining),
    remaining + HARD_LIMIT_SLACK_MS,
  );
}

// What ends a word though \b reads on: a newline or tab written out as an
// escape (`\nAKIA…` was sent as it was), and the underscore, as in `_name_`
// and `name_data`.
const WRITTEN_BREAK = /(?<!\\)\\+[ntr]/g;
const UNDERSCORES = /_+/g;
// One opening a word, as markdown italics do, hides a label: `_username: x_`.
const OPENING_UNDERSCORES = /(?<![\p{L}\p{N}_])_+(?=\p{L})/gu;
// The readings of the last text, since every rule asks about the same one.
let readings = { text: "", broken: "", spaced: "", opened: "" };

function readingsOf(text: string): typeof readings {
  if (text !== readings.text) {
    const broken = text.replace(WRITTEN_BREAK, (run) => "\n".repeat(run.length));
    const spaced = broken.replace(UNDERSCORES, (run) => " ".repeat(run.length));
    const opened = broken.replace(OPENING_UNDERSCORES, (run) => " ".repeat(run.length));
    readings = { text, broken, spaced, opened };
  }
  return readings;
}

// One rule's matches over the text: pure over (rule, text) with no budget
// state, so the whole-text and windowed drivers share it. A poisoned rule
// trips only itself here. Each driver decides what a trip means.
//
// The other readings only ever add findings: a path such as C:\Users\nick,
// or a key with underscores in it, still reads as written in the first. The
// underscore one is for personal data touching one: read everywhere, it turns
// `job_id` and `empty_input` into words that say something else.
function scanRule(rule: Rule, text: string): LocatedFinding[] {
  const findings = scanView(rule, text, text);
  const { broken, spaced, opened } = readingsOf(text);
  const add = (view: string, wanted: (found: LocatedFinding) => boolean) => {
    for (const found of scanView(rule, text, view))
      if (wanted(found) && !findings.some((had) => found.start < had.end && had.start < found.end))
        findings.push(found);
  };
  if (broken !== text) add(broken, () => true);
  if (rule.category === "pii" && spaced !== broken)
    add(spaced, ({ start, end }) => text[start - 1] === "_" || text[end] === "_");
  if (rule.category === "pii" && opened !== broken) add(opened, () => true);
  return findings.sort((a, b) => a.start - b.start);
}

// The rule's matches in `view`, which is `text` or a same-length reading of it;
// a finding has to stand in `text` itself.
function scanView(rule: Rule, text: string, view: string): LocatedFinding[] {
  const findings: LocatedFinding[] = [];
  for (const match of view.matchAll(rule.regex)) {
    const secretValue = rule.secretGroup != null ? match[rule.secretGroup] : match[0];

    if (!secretValue) continue;
    // Both the captured value and the whole match: a rule with a
    // `secretGroup` captures only part of what it matched, and the
    // connection-string rule stops at the `@`, so the host — the one thing
    // that separates `user:password@localhost` from `user:password@` in front
    // of real infrastructure — is outside the capture.
    const matchStart = match.index ?? 0;
    const matchEnd = matchStart + match[0].length;
    const following = view.slice(matchEnd, matchEnd + 64);
    const preceding = view.slice(Math.max(0, matchStart - 64), matchStart);
    if (!secretShaped(rule, secretValue, match, { preceding, following })) continue;
    if (isMisread(rule.id, secretValue, match[0], { preceding, following })) continue;
    if (rule.entropyThreshold != null && entropy(secretValue) < rule.entropyThreshold) continue;
    if (rule.validate != null && !rule.validate(secretValue, match)) continue;

    const score = contextScore(rule, view, matchStart, matchEnd);
    if (score === undefined) continue;

    const span = matchSpan(rule, match, matchStart, matchEnd);
    if (!span) continue;
    const { start, end } = span;
    if (text.slice(start, end) !== secretValue) continue;
    findings.push({
      ruleId: rule.id,
      description: rule.description,
      category: rule.category,
      matchRedacted: redact(secretValue),
      secretValue,
      score,
      start,
      end,
    });
  }
  return findings;
}

// False when the value reads as a placeholder, or a captured value is not
// shaped like a secret.
const LITERAL_CHECKS = new Set<unknown>([
  isCommandPassword,
  isLiteralCredential,
  isLiteralPassword,
]);

function secretShaped(
  rule: Rule,
  secretValue: string,
  match: RegExpMatchArray,
  { preceding, following }: { preceding: string; following: string },
): boolean {
  // The shape test applies only where the rule captured a free-form value.
  // A rule that matches a fixed prefix has already said what the thing is —
  // a Slack webhook is a URL and a secret, and asking whether it looks like
  // a URL is asking the wrong question.
  const capturesAValue = rule.secretGroup != null;
  // A PIN in an explicit password field is not an ordinary count. Only this
  // validator permits numbers; generic secret and entropy rules still refuse them.
  // A six-digit API token under a credential key is the same case.
  const literal = LITERAL_CHECKS.has(rule.validate);
  const literalPin = literal && /^\d+$/.test(secretValue);
  // `<password>…</password>` reads as a `<placeholder>` by its opening tag; the
  // value inside is what the placeholder test is for.
  const whole = rule.id === "credential-xml-element" ? secretValue : match[0];
  return !(
    rule.category === "secret" &&
    (isPlaceholder(secretValue, following) ||
      (capturesAValue &&
        ((!literalPin && isNotSecretShaped(secretValue)) ||
          isPlaceholder(whole, following) ||
          isNotSecretShaped(match[0]) ||
          keyDescribesRatherThanHolds(match[0]) ||
          isCodeIdentifier(match[0], secretValue) ||
          isProseAssignment(match[0], preceding, secretValue))))
  );
}

// The finding's score from context words near it, or undefined when the
// context rules it out.
function contextScore(
  rule: Rule,
  text: string,
  matchStart: number,
  matchEnd: number,
): number | undefined {
  const hasContext =
    !rule.contextWords || rule.contextWords.length === 0
      ? true
      : hasNearbyContextWord(
          text,
          matchStart,
          matchEnd,
          rule.contextWords,
          rule.contextWindow ?? effectiveContextWindow,
        );

  // Rules that require context (e.g. bare postal codes) are dropped when
  // no context label is nearby, to avoid flagging every 5-digit number.
  if (rule.requireContext && !hasContext) return undefined;

  // And the other way: a word nearby that says this is not what the rule is
  // for. `git clone git@github.com:…` and `ssh deploy@host` are addresses by
  // shape, and the command in front of them is what says they are not
  // anyone's mail.
  if (
    rule.excludeContext &&
    rule.excludeContext.length > 0 &&
    hasNearbyContextWord(
      text,
      matchStart,
      matchEnd,
      rule.excludeContext,
      rule.contextWindow ?? effectiveContextWindow,
    )
  ) {
    return undefined;
  }
  return hasContext ? 1.0 : 0.4;
}

function matchSpan(
  rule: Rule,
  match: RegExpMatchArray,
  matchStart: number,
  matchEnd: number,
): { start: number; end: number } | undefined {
  // Use the d-flag indices for the exact source location. Never use indexOf on the value.
  const indices = (match as unknown as { indices?: Array<[number, number] | undefined> }).indices;
  let start = matchStart;
  let end = matchEnd;
  if (rule.secretGroup != null) {
    const groupSpan = indices?.[rule.secretGroup];
    if (!groupSpan) return undefined;
    start = groupSpan[0];
    end = groupSpan[1];
  } else {
    const whole = indices?.[0];
    if (whole) {
      start = whole[0];
      end = whole[1];
    }
  }
  return { start, end };
}

// Maximum length of one SPACED_GAP: 8 spaces + CRLF + 16 hex + ':' + 8 spaces.
const MAX_SPACED_GAP = 35;

function isGapStart(ch: string | undefined): boolean {
  return ch === " " || ch === "\t" || ch === "\r" || ch === "\n";
}

// Necessary condition for spacedSource(literal) to match: its first three
// non-whitespace characters appear in order separated by whitespace-started
// gaps of at most MAX_SPACED_GAP chars.
function hasSpacedTriple(subject: string, c0: string, c1: string, c2: string): boolean {
  let at = subject.indexOf(c0);
  while (at >= 0) {
    const after0 = at + c0.length;
    if (isGapStart(subject[after0])) {
      const limit1 = Math.min(subject.length, after0 + MAX_SPACED_GAP);
      let p1 = subject.indexOf(c1, after0 + 1);
      while (p1 >= 0 && p1 <= limit1) {
        const after1 = p1 + c1.length;
        if (isGapStart(subject[after1])) {
          const p2 = subject.indexOf(c2, after1 + 1);
          if (p2 >= 0 && p2 <= after1 + MAX_SPACED_GAP) return true;
        }
        p1 = subject.indexOf(c1, p1 + 1);
      }
    }
    at = subject.indexOf(c0, at + 1);
  }
  return false;
}

// Fast native indexOf gate before entering vm.runInThisContext. Soundness:
// returns false only when the rule's regex mathematically cannot match `text`.
function ruleCanMatch(rule: Rule, text: string, lower: string): boolean {
  if (rule.prefilters) {
    const subject = rule.prefilters.ignoreCase ? lower : text;
    return rule.prefilters.needles.some((needle) => subject.includes(needle));
  }
  if (rule.inventoryLiteral !== undefined) {
    const ignoreCase = rule.regex.ignoreCase;
    const subject = ignoreCase ? lower : text;
    const lit = ignoreCase ? rule.inventoryLiteral.toLowerCase() : rule.inventoryLiteral;
    if (subject.includes(lit)) return true;
    const chars = Array.from(lit).filter((ch) => !/\s/u.test(ch));
    if (chars.length < MIN_SPACED_CHARS) return false;
    return hasSpacedTriple(subject, chars[0]!, chars[1]!, chars[2]!);
  }
  return true;
}

function scanUninterrupted(
  text: string,
  categories: ReadonlySet<Category>,
  budgetMs: number,
): LocatedFinding[] {
  const findings: LocatedFinding[] = [];
  const startedAt = Date.now();
  const lower = text.toLowerCase();

  for (const rule of activeRules()) {
    if (!categories.has(rule.category)) continue;
    const elapsed = Date.now() - startedAt;
    // Thrown rather than returned: a partial result is indistinguishable from a
    // clean one, and the hooks stop the call on an error they cannot explain.
    if (elapsed > budgetMs) throw new ScanBudgetExceeded(rule.id, elapsed);
    if (!ruleCanMatch(rule, text, lower)) continue;
    findings.push(...scanRule(rule, text));
  }

  return findings;
}

export interface WindowTrip {
  start: number;
  end: number;
}

// Bounded scanning: one budget for the whole text lets adversarial input
// (e.g. 100KB of dot-chains) exhaust it and fail the entire message open.
// Windows partition the budget so a poisoned region trips alone. The caller
// substitutes an explicit marker for tripped ranges (fail-closed, bounded).
export const SCAN_WINDOW_CHARS = 65_536;
export const SCAN_WINDOW_OVERLAP = 8_192;

export function mergeRanges(ranges: WindowTrip[]): WindowTrip[] {
  const sorted = [...ranges].sort((a, b) => a.start - b.start);
  const merged: WindowTrip[] = [];
  for (const range of sorted) {
    const last = merged[merged.length - 1];
    if (last && range.start <= last.end) {
      last.end = Math.max(last.end, range.end);
    } else {
      merged.push({ ...range });
    }
  }
  return merged;
}

// Poison that repeats stops being probed: after this many consecutive
// trips the rest is omitted unseen. Bounds total attempts when V8 timeouts
// fire late. Legitimate slow runs rarely trip twice in a row, let alone five
// times, and single-slice texts never reach the cutoff.
const MAX_CONSECUTIVE_TRIPS = 5;
// Per-rule V8 caps stay small on purpose: timeouts overshoot several-fold,
// so a small cap bounds the damage. The floor keeps legitimate slow rules
// (email-scale, ~200ms on hostile shapes) passing with margin. Without it,
// small shares would false-trip on realistic inputs like minified JS, which
// is worse than slow poison handling (poison is rare, minified JS is not).
const MIN_RULE_BUDGET_MS = 500;

// The floor grows with a raised budget, never shrinks with a lowered one. The
// cap is wall-clock, so a slow or busy host (an N100 running other work) runs
// a legitimate rule past 500ms and omits text it would have finished. Raising
// ITHILDIN_SCAN_BUDGET_MS is the one knob such a host turns; without this it
// only lengthened the envelope while the per-rule floor kept tripping.
export function ruleBudgetFloorMs(): number {
  return Math.max(
    MIN_RULE_BUDGET_MS,
    Math.floor((MIN_RULE_BUDGET_MS * activeScanBudgetMs) / DEFAULT_SCAN_BUDGET_MS),
  );
}

// ── Window cache ────────────────────────────────────────────
// A window's findings are pure over (slice text, category filter, rule set).
// The envelope is not part of that key: a slice that completed before the
// envelope died is replayed on the next request instead of re-scanned. Without
// this, a payload too large to finish in one envelope re-pays the same prefix
// every request and trips at the same offset forever.
//
// Keys are SHA-256 digests of the slice text plus the category filter. A slice
// is up to SCAN_WINDOW_CHARS. The digest lets exportWindowCache persist
// results without a second copy of the text, and without any value at all.
interface CachedWindow {
  size: number;
  findings: LocatedFinding[];
}

const WINDOW_CACHE = new Map<string, CachedWindow>();
const WINDOW_CACHE_MAX_BYTES = 16_000_000;
let windowCacheMaxBytes = WINDOW_CACHE_MAX_BYTES;
let windowCacheBytes = 0;
let windowCacheSerial = 0;

// Ranges, never values: exportWindowCache must not write a secret to disk.
// Values are sliced out of the text again on lookup.
interface WindowRangeRecord {
  ruleId: string;
  category: Category;
  start: number;
  end: number;
  score: number;
}

const IMPORTED_WINDOWS = new Map<string, { size: number; findings: WindowRangeRecord[] }>();
const IMPORTED_WINDOWS_MAX = 20_000;

// Bump when detection semantics change without changing rule identity,
// pattern, flags, or gating (a validator fix, for instance). Stale findings
// must never hide a new detection.
export const WINDOW_CACHE_VERSION = 3;
let rulesFingerprint: string | null = null;

function categoryKey(categories: ReadonlySet<Category>): string {
  return [...categories].sort().join(",");
}

function windowDigest(text: string, categories: ReadonlySet<Category>): string {
  return createHash("sha256")
    .update(categoryKey(categories))
    .update("\u0000")
    .update(text)
    .digest("hex");
}

// Everything a window result depends on besides its text. Runtime inventory
// rules are part of activeRules(), so a hostname or username change moves it.
export function activeRulesFingerprint(): string {
  if (rulesFingerprint !== null) return rulesFingerprint;
  const parts = [`v${WINDOW_CACHE_VERSION}`];
  for (const rule of activeRules()) {
    parts.push(
      [
        rule.id,
        rule.category,
        rule.regex.source,
        rule.regex.flags,
        String(rule.secretGroup ?? ""),
        String(rule.entropyThreshold ?? ""),
        rule.requireContext ? "1" : "0",
        (rule.contextWords ?? []).join("\u0001"),
        (rule.excludeContext ?? []).join("\u0001"),
        rule.validate ? "1" : "0",
      ].join("\u0002"),
    );
  }
  rulesFingerprint = createHash("sha256").update(parts.join("\u0003")).digest("hex");
  return rulesFingerprint;
}

function invalidateWindowCache(): void {
  WINDOW_CACHE.clear();
  IMPORTED_WINDOWS.clear();
  windowCacheBytes = 0;
  rulesFingerprint = null;
  windowCacheSerial++;
}

export function clearWindowCache(): void {
  invalidateWindowCache();
}

// Tests lower the byte budget to reach eviction; no argument restores it.
export function setWindowCacheBudget(bytes = WINDOW_CACHE_MAX_BYTES): void {
  invalidateWindowCache();
  windowCacheMaxBytes = bytes;
}

// Monotonic counter for "did anything new complete since the last save".
export function windowCacheRevision(): number {
  return windowCacheSerial;
}

function windowCacheCost(entry: CachedWindow): number {
  let cost = entry.size * 2;
  for (const finding of entry.findings) cost += finding.secretValue.length * 2;
  return cost;
}

// Callers store only after a miss, so a digest is never stored twice.
function windowCacheStore(digest: string, size: number, findings: LocatedFinding[]): void {
  assert(!WINDOW_CACHE.has(digest), "window stored once");
  const entry: CachedWindow = { size, findings };
  const cost = windowCacheCost(entry);
  if (cost > windowCacheMaxBytes) return;
  while (windowCacheBytes + cost > windowCacheMaxBytes) {
    const oldest = WINDOW_CACHE.keys().next().value;
    if (oldest === undefined) break;
    const evicted = WINDOW_CACHE.get(oldest);
    WINDOW_CACHE.delete(oldest);
    if (evicted) windowCacheBytes -= windowCacheCost(evicted);
  }
  WINDOW_CACHE.set(digest, entry);
  windowCacheBytes += cost;
  assert(windowCacheBytes <= windowCacheMaxBytes, "window cache within its bound");
  windowCacheSerial++;
}

function reconstructFinding(record: WindowRangeRecord, text: string): LocatedFinding {
  const secretValue = text.slice(record.start, record.end);
  const rule = activeRules().find((candidate) => candidate.id === record.ruleId);
  return {
    ruleId: record.ruleId,
    description: rule?.description ?? record.ruleId,
    category: record.category,
    matchRedacted: redact(secretValue),
    secretValue,
    score: record.score,
    start: record.start,
    end: record.end,
  };
}

// Completed slice findings, or null when this exact slice was never finished.
function windowCacheGet(text: string, categories: ReadonlySet<Category>): LocatedFinding[] | null {
  const digest = windowDigest(text, categories);
  const hit = WINDOW_CACHE.get(digest);
  if (hit) return hit.findings;
  const imported = IMPORTED_WINDOWS.get(digest);
  if (!imported || imported.size !== text.length) return null;
  const findings = imported.findings.map((record) => reconstructFinding(record, text));
  // Promote: later requests skip reconstruction, and the next export includes
  // these windows.
  windowCacheStore(digest, text.length, findings);
  return findings;
}

export interface WindowCacheSnapshot {
  version: number;
  fingerprint: string;
  entries: Array<{ digest: string; size: number; findings: WindowRangeRecord[] }>;
}

function rangeRecords(findings: LocatedFinding[]): WindowRangeRecord[] {
  return findings.map((finding) => ({
    ruleId: finding.ruleId,
    category: finding.category,
    start: finding.start,
    end: finding.end,
    score: finding.score ?? 0.4,
  }));
}

// Value-free view for persistence: rule ids, categories, offsets, scores.
// Never secretValue or matchRedacted.
export function exportWindowCache(): WindowCacheSnapshot {
  const entries: WindowCacheSnapshot["entries"] = [];
  const seen = new Set<string>();
  for (const [digest, entry] of WINDOW_CACHE) {
    seen.add(digest);
    entries.push({ digest, size: entry.size, findings: rangeRecords(entry.findings) });
  }
  for (const [digest, entry] of IMPORTED_WINDOWS) {
    if (seen.has(digest)) continue;
    entries.push({ digest, size: entry.size, findings: entry.findings });
  }
  return { version: WINDOW_CACHE_VERSION, fingerprint: activeRulesFingerprint(), entries };
}

// The windows of each text, scanned here, in the snapshot form another
// thread imports. A scan thread does the regex work so the thread that
// serves requests does not: importWindowCache drops the whole answer unless
// both hold the same rules, and a window that tripped or was evicted is left
// out, so the importer scans that one itself. Nothing here decides a
// redaction; it only fills a cache of a pure function.
export function scanToSnapshot(texts: readonly string[]): WindowCacheSnapshot {
  const entries: WindowCacheSnapshot["entries"] = [];
  withScanBudget(() => {
    for (const text of texts) {
      if (text.length === 0) continue;
      scanWindows(text);
      for (const slice of windowSlices(text.length)) {
        const digest = windowDigest(text.slice(slice.start, slice.end), ALL_CATEGORIES);
        const hit = WINDOW_CACHE.get(digest);
        if (hit) entries.push({ digest, size: hit.size, findings: rangeRecords(hit.findings) });
      }
    }
  });
  return { version: WINDOW_CACHE_VERSION, fingerprint: activeRulesFingerprint(), entries };
}

function isWindowRangeRecord(value: unknown): value is WindowRangeRecord {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  return (
    typeof record.ruleId === "string" &&
    (record.category === "secret" || record.category === "pii") &&
    Number.isInteger(record.start) &&
    (record.start as number) >= 0 &&
    Number.isInteger(record.end) &&
    (record.end as number) >= (record.start as number) &&
    typeof record.score === "number" &&
    Number.isFinite(record.score)
  );
}

// Loads a snapshot written by a previous process. Returns the number of
// windows accepted. A snapshot whose version or fingerprint differs is
// ignored: stale findings must not hide a new detection.
export function importWindowCache(snapshot: unknown): number {
  if (typeof snapshot !== "object" || snapshot === null) return 0;
  const { version, fingerprint, entries } = snapshot as Partial<WindowCacheSnapshot>;
  if (version !== WINDOW_CACHE_VERSION) return 0;
  if (fingerprint !== activeRulesFingerprint()) return 0;
  if (!Array.isArray(entries)) return 0;
  let accepted = 0;
  for (const entry of entries) {
    if (accepted >= IMPORTED_WINDOWS_MAX) break;
    if (typeof entry !== "object" || entry === null) continue;
    const { digest, size, findings } = entry as Record<string, unknown>;
    if (typeof digest !== "string" || digest.length !== 64) continue;
    if (!Number.isInteger(size) || (size as number) < 0) continue;
    if (!Array.isArray(findings)) continue;
    if (!findings.every((f) => isWindowRangeRecord(f) && f.end <= (size as number))) continue;
    // A scan thread imports on every request, not once at startup: the bound
    // holds across calls, oldest out first.
    if (IMPORTED_WINDOWS.size >= IMPORTED_WINDOWS_MAX && !IMPORTED_WINDOWS.has(digest)) {
      const oldest = IMPORTED_WINDOWS.keys().next().value;
      if (oldest !== undefined) IMPORTED_WINDOWS.delete(oldest);
    }
    IMPORTED_WINDOWS.set(digest, {
      size: size as number,
      findings: findings as WindowRangeRecord[],
    });
    accepted++;
  }
  return accepted;
}

// A text's windows as texts of their own. A window's result is keyed by its
// slice alone, so scanning a piece by itself fills the same cache entry the
// whole text would look up; this is what lets several scan threads share one
// long string instead of one thread taking all of it.
export function windowPieces(text: string): string[] {
  return windowSlices(text.length).map((slice) => text.slice(slice.start, slice.end));
}

// Window bounds over a text, each overlapping the next by SCAN_WINDOW_OVERLAP.
function windowSlices(length: number): WindowTrip[] {
  const step = SCAN_WINDOW_CHARS - SCAN_WINDOW_OVERLAP;
  const slices: WindowTrip[] = [];
  for (let start = 0; start < length; start += step) {
    const end = Math.min(start + SCAN_WINDOW_CHARS, length);
    slices.push({ start, end });
    if (end === length) break;
  }
  // Windows cover the text from its first character to its last, and each
  // overlaps the next: a gap would pass text through unscanned.
  assert(slices[0]?.start === 0 && slices.at(-1)?.end === length, "windows span the text");
  for (const [i, slice] of slices.entries())
    assert(i === 0 || slice.start < slices[i - 1]!.end, "windows overlap");
  return slices;
}

function pushShifted(into: LocatedFinding[], found: LocatedFinding[], offset: number): void {
  for (const finding of found) {
    into.push({ ...finding, start: finding.start + offset, end: finding.end + offset });
  }
}

// `spent`: the envelope ran out partway; findings so far stand and the rest
// of the text is omitted. `tripped`: a rule timed out under its own cap.
type SliceScan = { findings: LocatedFinding[]; tripped: boolean; spent: boolean };

// One window through every rule. Per-rule isolation: a poisoned rule trips
// alone and the slice keeps every other rule's findings (a tripped slice
// previously discarded findings its completed rules had already earned).
function scanSlice(
  sliceText: string,
  categories: ReadonlySet<Category>,
  rules: readonly Rule[],
  ruleCap: number,
  remaining: () => number,
): SliceScan {
  const out: SliceScan = { findings: [], tripped: false, spent: false };
  const sliceLower = sliceText.toLowerCase();
  for (const rule of rules) {
    if (!categories.has(rule.category)) continue;
    const ruleRemaining = remaining();
    if (ruleRemaining <= 0) return { ...out, spent: true };
    if (!ruleCanMatch(rule, sliceText, sliceLower)) continue;
    try {
      // The comfort floor never overrides the remaining envelope. V8 can
      // overshoot, so also check between rules, not only between windows.
      const located = runInterruptibly(
        () => scanRule(rule, sliceText),
        Math.min(ruleCap, ruleRemaining),
      );
      for (const f of located) out.findings.push(f);
    } catch (error) {
      if (!(error instanceof ScanBudgetExceeded)) throw error;
      // A timeout allocated the entire remaining envelope. Millisecond
      // rounding can leave a fraction on the wall clock. Do not start
      // another rule with that apparent remainder.
      if (ruleRemaining <= ruleCap) return { ...out, spent: true };
      out.tripped = true;
    }
  }
  // Include the final rule: a single-window scan has no next iteration in
  // which to notice an overshoot. Unfinished coverage must stay explicit.
  return { ...out, spent: remaining() <= 0 };
}

// Overlapping windows report the same occurrence twice. Collapse by
// exact location so the renderer sees each occurrence once.
function dedupeLocated(findings: LocatedFinding[]): LocatedFinding[] {
  const seen = new Set<string>();
  return findings.filter((f) => {
    const key = `${f.ruleId}\u0000${f.category}\u0000${f.start}\u0000${f.end}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export function scanWindows(
  text: string,
  categories: ReadonlySet<Category> = ALL_CATEGORIES,
): { findings: LocatedFinding[]; trips: WindowTrip[] } {
  const findings: LocatedFinding[] = [];
  const trips: WindowTrip[] = [];
  if (text.length === 0) return { findings, trips };
  const slices = windowSlices(text.length);
  // Envelope measured locally so spending accumulates: each slice shares
  // what is LEFT, never a fresh full budget. The V8 cap scales with the
  // share (a flat +2000ms slack would dominate small shares and defeat
  // the envelope for many-slice inputs).
  const startedAt = Date.now();
  const totalBudget = remainingBudget();
  const remaining = () => totalBudget - (Date.now() - startedAt);
  let consecutiveTrips = 0;
  for (const [i, slice] of slices.entries()) {
    const sliceText = text.slice(slice.start, slice.end);
    // Cache first: a window that completed before is free, and an envelope
    // another string already spent must not turn a known-clean slice into an
    // omission.
    const cached = windowCacheGet(sliceText, categories);
    if (cached !== null) {
      pushShifted(findings, cached, slice.start);
      consecutiveTrips = 0;
      continue;
    }
    // Fail closed once the envelope is spent or poison repeats: everything
    // from here on becomes one omitted span instead of passing through.
    const left = remaining();
    if (left <= 0 || consecutiveTrips >= MAX_CONSECUTIVE_TRIPS) {
      trips.push({ start: slice.start, end: text.length });
      break;
    }
    const rules = activeRules();
    const ruleShare = left / (slices.length - i) / Math.max(rules.length, 1);
    const ruleCap = Math.max(ruleBudgetFloorMs(), ruleShare * 2);
    const scanned = scanSlice(sliceText, categories, rules, ruleCap, remaining);
    pushShifted(findings, scanned.findings, slice.start);
    if (scanned.spent) {
      trips.push({ start: slice.start, end: text.length });
      return { findings, trips: mergeRanges(trips) };
    }
    if (scanned.tripped) {
      // Not cached. A rule that timed out under this envelope may complete
      // under a fuller one. A second bounded V8 timeout is cheaper than a
      // frozen omission.
      trips.push({ ...slice });
      consecutiveTrips++;
    } else {
      consecutiveTrips = 0;
      windowCacheStore(windowDigest(sliceText, categories), sliceText.length, scanned.findings);
    }
  }
  return { findings: dedupeLocated(findings), trips: mergeRanges(trips) };
}
