// The engine as the proxy uses it: redact a provider request body, and
// swap stand-ins in the model's tool calls back to real values.
//
// The engine is ../engine (core.ts + lib/), and this proxy is the only place
// it runs: every agent (Claude, Pi, local models) points its provider base
// URL here. The proxy is a single long-lived process for every agent and
// session, so its stand-ins come from one persistent key (proxy-alias-key):
// a restart keeps them stable, and so keeps the provider's prompt cache warm.
//
// Every request carries the whole conversation, and redacting it re-mints
// every stand-in the model can name, so the book never needs to be saved.

import { createHash, createHmac } from "node:crypto";
import { memoHash } from "./memo-hash.ts";
import { existsSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import {
  aliases,
  asUserText,
  collectValues,
  blocksInventoryAccess,
  blocksSecretAccess,
  inventoryReadAllowed,
  secretReadAllowed,
  candidatePaths,
  flushScanCache,
  isSecretPath,
  latestAllowTags,
  loadScanCache,
  loadSwapped,
  saveLearned,
  saveSwapped,
  secretValues,
  redactValue,
  rememberSwapped,
  setAliasBook,
} from "../engine/core.ts";
import {
  AliasBook,
  aliasKind,
  aliasKeyPath,
  aliasMatches,
  aliasSpans,
  loadAliasKey,
  registerAliasLabels,
  type Resolved,
} from "../engine/lib/aliases.ts";
import { REPLY_TEXT, reportActivity } from "../engine/lib/activity.ts";
import { assert } from "../engine/lib/assert.ts";
import { type Message, userTypedText } from "../engine/lib/inspector.ts";
import { setting } from "../engine/lib/names.ts";
import {
  aliasLabels,
  aliasStyle,
  inventoryLiterals,
  setRuntimeInventory,
  withScanBudget,
} from "../engine/lib/rules.ts";
import {
  collectRuntimeIdentity,
  identityFromGit,
  identityFromNetworkFiles,
  identityFromOs,
  identityFromRepos,
  identityFromSsh,
  identityFromTailscale,
  identityFromToolConfigs,
  identityFromWifi,
} from "../engine/lib/runtime-inventory.ts";
import {
  compileInventoryEntry,
  type InventoryEntry,
  scan as scanRules,
} from "../engine/lib/rules.ts";
import { scriptCalls } from "./nested.ts";
import { isSubagent, withEarnedTags } from "./subagent.ts";
import { CODE_TOOL, planSwapBack, reachesNetwork } from "../engine/lib/swap-back.ts";
import { holdsInputNote, NOTE_AS_INPUT } from "./input-note.ts";
import { allowHint, protectedBlocked, protectedFinding, shellWrites } from "./protect.ts";
import { SPELLED_BLOCKED, spellsMasked, UNMASK_BLOCKED, unmasksText } from "./unmask.ts";
import {
  consumeLabelsDirty,
  conversationLabel,
  copiesData,
  exportSessionLabels,
  importSessionLabels,
  callKey,
  UNIQUE_ID,
  type Label,
  PRIVATE_SEND,
  readsOutside,
  type Seen,
  sendsOut,
  SUBAGENT_TOOLS,
  unguardedTools,
  UNTRUSTED_SEND,
} from "./trust.ts";
import {
  BASH_TOOLS,
  isMcpTool,
  LOCAL_TOOLS,
  localToolName,
  shellCommand,
  writeTargets,
} from "./tools.ts";
import { argsKey, initReplay, recordOriginal, replayOriginal, saveReplay } from "./replay.ts";
import { geminiView, mapGeminiResults, noteGeminiCalls } from "./gemini.ts";
import { hostCall, mapResponsesResult } from "./host-calls.ts";
import { type HiddenAt, revealHidden } from "./hidden.ts";

export type Format = "anthropic" | "chat" | "responses" | "gemini";

// The key a request's conversation is under.
function listKey(format: Format): "messages" | "input" | "contents" {
  return format === "responses" ? "input" : format === "gemini" ? "contents" : "messages";
}

// The request as the history readers take it: a Gemini one through its
// Anthropic-shaped view (gemini.ts), whose items line up with its turns.
function readable(
  format: Format,
  body: Record<string, unknown>,
): { format: Format; body: Record<string, unknown> } {
  return format === "gemini" ? { format: "anthropic", body: geminiView(body) } : { format, body };
}

// Scan results survive a restart (which every rules change triggers): cold,
// one long conversation costs seconds; loaded, tens of milliseconds. The file
// holds rule ranges keyed by text hashes, never values, and is dropped when
// the rules change.
let scanCacheBase: string | undefined;

export function saveScanCache(): void {
  flushScanCache(scanCacheBase);
  saveReplay();
  aliases().saveCounters();
  saveSwapped();
  if (scanCacheBase) saveSessions(`${scanCacheBase}-sessions.json`);
}

// What decides the bytes of later requests, saved as soon as it changes and
// before the request that changed it goes upstream: a stand-in minted, a turn's
// original kept, a value learned, a session's switch or a blocked call. Saved
// only every 30 seconds, a crash (an OOM kill, a power cut) lost what came
// since, and the next request minted those values new stand-ins: a cache write
// for each conversation holding one (proxy/sim/restart.ts --crash found it).
// Each part writes only when it changed, so most requests write nothing; the
// scan cache stays on the timer, as losing it costs time, not bytes.
let sessionsChanged = false;

export function saveDecisive(): void {
  saveReplay();
  aliases().saveCounters();
  saveLearned();
  if ((sessionsChanged || consumeLabelsDirty()) && scanCacheBase) {
    saveSessions(`${scanCacheBase}-sessions.json`);
    sessionsChanged = false;
  }
}

// Per-session switches and blocked calls, kept across a restart: each decides
// bytes of every later request (a compacted history no longer holds the
// prompt that set a switch; a blocked call's result is its notice), so losing
// them rewrote those conversations to the cache. Nothing in it is new to the
// provider: tags and switches were typed into prompts, notices were sent.
function saveSessions(file: string): void {
  const state = {
    blocked: [...blockedCalls],
    tags: [...sessionTags].map(([session, tags]) => [session, [...tags]]),
    shapes: [...sessionShapes],
    images: [...sessionImages],
    labels: exportSessionLabels(),
  };
  try {
    const tmp = `${file}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(state), { mode: 0o600 });
    renameSync(tmp, file);
  } catch {
    // Not kept costs one cache write per affected conversation after a restart.
  }
}

function loadSessions(file: string): void {
  let state: Record<string, unknown>;
  try {
    state = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
  } catch {
    return;
  }
  const pairs = (key: string): [string, unknown][] =>
    Array.isArray(state[key])
      ? (state[key] as unknown[]).filter(
          (pair): pair is [string, unknown] => Array.isArray(pair) && typeof pair[0] === "string",
        )
      : [];
  for (const [id, notice] of pairs("blocked"))
    if (typeof notice === "string") blockedCalls.set(id, notice);
  for (const [session, tags] of pairs("tags"))
    if (Array.isArray(tags)) rememberTags(session, new Set(tags.map(String)));
  for (const [session, on] of pairs("shapes"))
    if (typeof on === "boolean") rememberShape(session, on);
  for (const [session, on] of pairs("images"))
    if (typeof on === "boolean") rememberImages(session, on);
  importSessionLabels(state.labels);
}

// This machine's identity, as runtime inventory. The proxy serves every
// project, so git remotes come from every repository under the roots
// ($ITHILDIN_REPO_ROOTS, colon-separated; default: home).
function collectIdentity(): InventoryEntry[] {
  const infra = setting("INFRA_INVENTORY") !== "off";
  const roots = setting("REPO_ROOTS")?.split(":").filter(Boolean);
  return collectRuntimeIdentity({
    ...identityFromOs(),
    ...identityFromGit(),
    ...(infra
      ? {
          ...identityFromSsh(),
          ...identityFromRepos(roots),
          ...identityFromWifi(),
          ...identityFromNetworkFiles(),
          ...identityFromToolConfigs(),
          ...identityFromTailscale(),
        }
      : {}),
  });
}

// Every value ever collected, keyed by literal. A value only ever joins:
// one that stops being collected (Wi-Fi out of range, a peer offline) is
// still in earlier turns, and every request resends the whole conversation.
// Bounded like every rule source: each entry is a regex on every scan.
const knownIdentity = new Map<string, InventoryEntry>();
export const IDENTITY_ENTRIES_MAX = 1000;

// Kept across a restart too, for the same reason: a proxy started before the
// network was up missed the LAN's search domain until its first refresh, and
// one started on another network forgot every value it had seen on this one.
// Either way the turns naming them were redacted another way and the whole
// conversation was written to the cache again. Unlike the rest of the state
// this holds the values themselves, since each is a rule's literal; they are
// this machine's own, read from its files and commands, and the directory is
// the user's alone (0700) and refused to the model's tools.
let identityFile: string | undefined;

function saveIdentity(): void {
  if (!identityFile) return;
  try {
    const tmp = `${identityFile}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(identityEntries()), { mode: 0o600 });
    renameSync(tmp, identityFile);
  } catch {
    // Not kept: one not collected after a restart rewrites the conversations naming it.
  }
}

// Saved entries that still compile; a damaged one is dropped, not fatal.
function loadIdentity(file: string): InventoryEntry[] {
  let saved: unknown;
  try {
    saved = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return []; // Absent or unreadable: collected afresh.
  }
  if (!Array.isArray(saved)) return [];
  return saved.filter((entry): entry is InventoryEntry => {
    try {
      compileInventoryEntry(entry);
      return true;
    } catch {
      return false;
    }
  });
}

// Merges fresh entries into the known ones and returns whether any joined.
// A new literal whose id is taken gets the next free number on that id,
// which keeps the id's kind (host, ip, ssid) for its stand-in.
export function mergeIdentity(
  known: Map<string, InventoryEntry>,
  fresh: InventoryEntry[],
): boolean {
  const ids = new Set([...known.values()].map((entry) => entry.id));
  assert(ids.size === known.size, "known identity ids are unique");
  let joined = false;
  for (const entry of fresh) {
    const key = entry.caseSensitive === false ? entry.literal.toLowerCase() : entry.literal;
    if (known.has(key)) continue;
    if (known.size >= IDENTITY_ENTRIES_MAX) {
      process.stderr.write(
        `ithildin: identity inventory full at ${IDENTITY_ENTRIES_MAX}; ` +
          "newer values are not covered\n",
      );
      break;
    }
    let id = entry.id;
    const stem = id.replace(/-\d+$/, "");
    // At most ids.size numbers are taken, so ids.size + 2 is always free.
    for (let n = 2; ids.has(id) && n <= ids.size + 2; n++) id = `${stem}-${n}`;
    assert(!ids.has(id), "a renumbered identity id is free");
    ids.add(id);
    known.set(key, { ...entry, id });
    joined = true;
  }
  assert(known.size <= IDENTITY_ENTRIES_MAX, "known identity within its bound");
  return joined;
}

// The installed identity entries, for scan threads to run the same rules.
export function identityEntries(): InventoryEntry[] {
  return [...knownIdentity.values()];
}

// Collects again (a new network, a new clone) and installs the rules when
// anything joined. Unchanged, the rules and every scan cache stay as they are.
export function refreshIdentity(collect: () => InventoryEntry[] = collectIdentity): boolean {
  if (!mergeIdentity(knownIdentity, collect())) return false;
  saveIdentity();
  setRuntimeInventory([...knownIdentity.values()]);
  registerAliasLabels(aliasLabels());
  seedStandIns();
  return true;
}

// Every known value's stand-in, minted before any request so swap-back knows
// it. A home directory once came out whole as a user's stand-in, "/home/"
// included; that form is minted too, for swap-back only, so a conversation
// that already holds it still has its paths put back.
function seedStandIns(): void {
  if (aliasStyle() !== "stand-ins") return;
  for (const entry of inventoryLiterals()) {
    aliases().standIn(entry.ruleId, entry.literal, entry.label);
    if (aliasKind(entry.ruleId) === "home") aliases().standIn("pii-home-user", entry.literal);
  }
}

export function initEngine(
  keyFile = setting("PROXY_KEY_FILE") ?? path.join(path.dirname(aliasKeyPath()), "proxy-alias-key"),
): void {
  scanCacheBase = path.join(path.dirname(keyFile), "proxy");
  identityFile = `${scanCacheBase}-identity.json`;
  // Saved first, so a value keeps the id (and so the stand-in) it had.
  const saved = loadIdentity(identityFile);
  mergeIdentity(knownIdentity, saved);
  mergeIdentity(knownIdentity, collectIdentity());
  setRuntimeInventory([...knownIdentity.values()]);
  registerAliasLabels(aliasLabels());
  // Makes the state directory on a first start, so saved after it.
  const aliasKey = loadAliasKey(keyFile);
  if (saved.length !== knownIdentity.size) saveIdentity();
  const book = new AliasBook(aliasKey);
  setAliasBook(book);
  book.loadCounters(`${scanCacheBase}-standins.json`);
  initReplay(
    createHmac("sha256", aliasKey).update("replay").digest(),
    `${scanCacheBase}-replay.json`,
  );
  loadScanCache(scanCacheBase);
  loadSwapped(
    createHmac("sha256", aliasKey).update("recall").digest(),
    `${scanCacheBase}-swapped.json`,
  );
  loadSessions(`${scanCacheBase}-sessions.json`);
  seedStandIns();
}

// ── allow tags ──────────────────────────────────────────────────────────────
// The latest thing the user typed decides, including a message typed mid-turn
// beside a tool result (typedBlocks).

function textBlocks(content: unknown): Array<{ type: "text"; text: string }> {
  if (typeof content === "string") return [{ type: "text", text: content }];
  if (!Array.isArray(content)) return [];
  return content.flatMap((block) => {
    if (typeof block === "string") return [{ type: "text" as const, text: block }];
    if (!block || typeof block !== "object") return [];
    const { type, text } = block as { type?: unknown; text?: unknown };
    return (type === "text" || type === "input_text") && typeof text === "string"
      ? [{ type: "text" as const, text }]
      : [];
  });
}

// [raw] and [shape] turn context shaping off and on for the rest of the
// session, the way [allow-images:session] and [mask-images] do for images:
// the proxy remembers the switch per session, because the prompt that set it
// may be compacted out of the history. Only what the user typed counts, so a
// system reminder or a transcript quoting the tag does not move it. A client
// without a session header gets no switch (shape.ts, status.ts).

const PROTECTED_TAG = /\[allow-protected\]/i;
const SEND_TAG = /\[allow-send\]/i;
const ONCE_TAG = /\[allow-once:([0-9a-f]{8})\]/gi;

// An instruction to summarize, sent as a user turn after the whole
// conversation: Claude Code's compact instruction, and pi-cached-compaction's
// (summaryInstruction), which resends the request before it byte for byte so
// the summary reads it from the cache.
const SUMMARY_ASKED_SOURCE =
  "CRITICAL: Respond with TEXT ONLY\\. Do NOT call any tools\\." +
  "|Stop working on the task and do not call any tools\\. " +
  "Write a structured context checkpoint summary\\b";
const SUMMARY_ASKED = new RegExp(`^\\s*(?:${SUMMARY_ASKED_SOURCE})`);

// Whether the newest turn asks for the conversation before it to be
// summarized. Such a request is the one before it plus that turn, and its
// history is about to be replaced, so shaping must not rewrite it (shape.ts).
export function asksForSummary(list: unknown[]): boolean {
  const last = list.at(-1) as { role?: unknown; content?: unknown } | undefined;
  if (!last || typeof last !== "object" || last.role !== "user") return false;
  return textBlocks(last.content).some((block) => SUMMARY_ASKED.test(block.text));
}

// A request whose one user turn is the whole conversation written out, to be
// summarized (Pi's and opencode's own; AGENT_WRITTEN below names them).
const TRANSCRIPT_SOURCE =
  "Here is the conversation so far:\\s*<conversation>|<conversation>\\n|# Conversation\\n";
const TRANSCRIPT_LATER = "\\n\\nThe following is the conversation history:\\n\\n";
const TRANSCRIPT = new RegExp(`^\\s*(?:${TRANSCRIPT_SOURCE})|${TRANSCRIPT_LATER}`);

function holdsTranscript(list: unknown[]): boolean {
  const last = list.findLast((item) => (item as { role?: unknown } | null)?.role === "user");
  const { content } = (last ?? {}) as { content?: unknown };
  return textBlocks(content).some((block) => TRANSCRIPT.test(block.text));
}

// User text the user did not type: summaries and transcripts the agent
// writes, which can quote tags (a tool's notice saying which to type). Claude
// Code's and Pi's summaries (COMPACTION_SUMMARY_PREFIX, BRANCH_SUMMARY_PREFIX);
// opencode's summary request, whose one user message holds the whole history
// (buildPrompt, or a plugin prompt and "The following is the conversation
// history:"); opencode v2's checkpoint and shell turns (to-llm-message.ts);
// Pi's summary requests (generateSummary, generateTurnPrefixSummary,
// generateBranchSummary), and the instructions sent after the whole
// conversation (SUMMARY_ASKED). Also what Claude Code sends as the user for a
// hook, a background task and a skill, and Codex's own user items: the
// instruction files, the environment, a shell command, a subagent's report
// (contextual_user_message.rs; written from memory, not seen in real traffic).
const AGENT_WRITTEN = new RegExp(
  "^\\s*(?:This session is being continued from a previous conversation\\b" +
    "|The conversation history before this point was compacted into the following summary:" +
    "|The following is a summary of a branch that this conversation came back from:" +
    `|${TRANSCRIPT_SOURCE}|${SUMMARY_ASKED_SOURCE}` +
    "|<conversation-checkpoint>" +
    "|\\S+ hook feedback:" +
    "|\\[SYSTEM NOTIFICATION - NOT USER INPUT\\]" +
    "|Base directory for this skill: " +
    "|Another language model started to solve this problem\\b" +
    "|# AGENTS\\.md instructions for " +
    "|<(?:environment_context|user_instructions|user_shell_command|turn_aborted" +
    "|subagent_notification|hook_prompt)\\b" +
    "|Shell command: " +
    "|Result of calling the \\S+ tool:)" +
    `|${TRANSCRIPT_LATER}`,
);

// A file or resource the harness attaches to the prompt: the header, and
// the block after it holds the content (opencode's @file and MCP resource
// parts, Claude Code's @-mentioned files).
const ATTACHED = /^\s*(?:Called the \S+ tool with the following input: |Reading MCP resource: )/;

// A slash command that stands for a text (a skill, a prompt file): the block
// after it is that text. Claude Code's own commands (/clear) open with
// <command-name> and have none.
const COMMAND = /^\s*<command-message>/;
const COMMAND_ARGS = /<command-args>([\s\S]*?)<\/command-args>/;

// A skill's file, which Pi puts before what the user typed and Codex sends on
// its own. To the last closing tag: the file may hold one.
const SKILL_FILE = /^\s*<skill[\s>](?:[\s\S]*<\/skill>|[\s\S]*$)/;

// The text block of a user turn the user typed, or none: the first with text
// left once harness wrappers and fences are stripped. Attachments, file
// contents and MCP resources come after it, or are skipped by their header;
// an attached file holding a tag is not the user asking for it.
// `ownCommand`: a slash command here is the user's, so its arguments are typed.
function promptBlocks(content: unknown, ownCommand = true): Array<{ type: "text"; text: string }> {
  const blocks = textBlocks(content);
  for (const [i, block] of blocks.entries()) {
    const before = i > 0 ? blocks[i - 1]!.text : "";
    if (COMMAND.test(before)) {
      const args = ownCommand ? COMMAND_ARGS.exec(before)?.[1]?.trim() : undefined;
      if (args) return [{ type: "text", text: args }];
      continue;
    }
    if (AGENT_WRITTEN.test(block.text) || ATTACHED.test(block.text)) continue;
    if (ATTACHED.test(before)) continue;
    const text = block.text.replace(SKILL_FILE, "");
    const typed = userTypedText({ role: "user", content: [{ type: "text", text }] }).trim();
    // Again without the wrappers: a reminder can come first in the same block.
    if (typed !== "" && !AGENT_WRITTEN.test(typed)) return [{ type: "text", text }];
  }
  return [];
}

// The typed prompt of a user turn, a tool-result turn's included. Anthropic
// tool results come back as user turns, and a message the user types while
// the agent works rides in the next one, after the results: Claude Code's
// queued message, opencode's steered prompt (the AI SDK merges it into the
// result's turn). The model writes no part of a user turn, so text there is
// the harness's; after the last result, through the filters a prompt goes
// through (wrapped notices, summaries, attached files), it is the user's.
// Skipping these turns left a tag typed mid-turn doing nothing until the
// next full prompt. Chat and Responses (Codex) send results as items of their
// own, so a message typed mid-turn is already a user item there.
function typedBlocks(content: unknown): Array<{ type: "text"; text: string }> {
  if (!Array.isArray(content)) return promptBlocks(content);
  const last = content.findLastIndex(
    (block) => (block as { type?: unknown } | null)?.type === "tool_result",
  );
  // A command beside tool results is a skill the model called, its arguments too.
  return promptBlocks(content.slice(last + 1), last < 0);
}

// The tags each session's latest prompt carried, for a summary request whose
// one user turn is the conversation written out, which would otherwise mask
// what the user allowed, and for what a subagent may be given (userHolds).
// Oldest sessions go first.
const SESSION_TAGS_MAX = 256;
const sessionTags = new Map<string, Set<string>>();

function rememberTags(session: string, tags: Set<string>) {
  const old = sessionTags.get(session);
  if (!old || old.size !== tags.size || [...tags].some((tag) => !old.has(tag)))
    sessionsChanged = true;
  sessionTags.delete(session);
  sessionTags.set(session, new Set(tags));
  if (sessionTags.size > SESSION_TAGS_MAX) sessionTags.delete(sessionTags.keys().next().value!);
}

// Any allow tag with :session holds for every later request of
// the session; the same tag with :mask ends it, and [mask] ends them all
// (the image switch too). Kept per session for a history that no longer holds
// the prompt (compacted), cleared by a restart: a grant forgotten for days
// should not come back with the proxy. A client without a session header gets
// none. Images have their own switch below, which keeps earlier turns as sent.
const SESSION_GRANT = /\[allow-(pii|secrets?|all|protected|send):(session|mask)\]|\[mask\]/gi;
const sessionGrants = new Map<string, Set<string>>();

// What each grant opens. [allow-all:session] opens what [allow-all] does for
// the prompt it is typed in.
const GRANT_OPENS: Record<string, string[]> = {
  pii: ["pii"],
  secret: ["secret"],
  all: ["all", "pii", "secret", "protected", "send", "images"],
  protected: ["protected"],
  send: ["send"],
};

// The session's grants after this request: its history's typed prompts, in
// order, over what the session held before. The last tag naming a grant
// decides it, so reading the same history twice changes nothing.
function sessionGrantsFor(list: unknown[], session: string): Set<string> {
  const grants = new Set(sessionGrants.get(session));
  let changed = false;
  for (const item of list) {
    for (const { grant, on } of typedGrants(item)) {
      changed = true;
      if (grant === undefined) grants.clear();
      else if (on) grants.add(grant);
      else grants.delete(grant);
    }
  }
  if (changed) {
    sessionGrants.delete(session);
    sessionGrants.set(session, grants);
    if (sessionGrants.size > SESSION_TAGS_MAX)
      sessionGrants.delete(sessionGrants.keys().next().value!);
  }
  return grants;
}

// The grant tags one history item's typed prompt holds, in order. grant is
// undefined for [mask], which ends them all; on, whether it opens the grant.
function typedGrants(item: unknown): Array<{ grant: string | undefined; on: boolean }> {
  if (!item || typeof item !== "object") return [];
  const entry = item as { role?: unknown; content?: unknown };
  if (entry.role !== "user") return [];
  const typed = userTypedText({ role: "user", content: typedBlocks(entry.content) });
  return [...typed.matchAll(SESSION_GRANT)].map((match) => ({
    grant: match[1]?.toLowerCase().replace("secrets", "secret"),
    on: match[2]?.toLowerCase() === "session",
  }));
}

// What the user has open in a session now: the latest prompt's tags and the
// session's grants. All that a subagent of it can be given (subagent.ts).
function userHolds(session: string): Set<string> {
  const held = new Set(sessionTags.get(session));
  for (const grant of heldGrants(session)) for (const tag of GRANT_OPENS[grant]!) held.add(tag);
  if (sessionImages.get(session)) held.add("images");
  if (held.has("all")) for (const tag of GRANT_OPENS.all!) held.add(tag);
  return held;
}

// The grants `session` holds now, for the journal (warnings.ts).
export function heldGrants(session: string | undefined): ReadonlySet<string> {
  return (session && sessionGrants.get(session)) || new Set();
}

export function requestAllowTags(
  format: Format,
  body: Record<string, unknown>,
  session?: string | null,
  granted: readonly string[] = [],
): Set<string> {
  const tags = promptAllowTags(format, body, session);
  // A route's standing grants (routes.json `allow`), only pii and secret.
  for (const grant of granted) for (const tag of GRANT_OPENS[grant] ?? []) tags.add(tag);
  const list =
    format === "responses"
      ? typeof body.input === "string"
        ? [{ role: "user", content: body.input }]
        : body.input
      : body.messages;
  // A subagent sharing the session only reads its grants: a fork replays the
  // history it started from, and brought back a grant the user had ended since.
  if (session && Array.isArray(list))
    for (const grant of sessionGrantsFor(isSubagent(format, body) ? [] : list, session))
      for (const tag of GRANT_OPENS[grant]!) tags.add(tag);
  // [allow-all] lifts every guard, the one on config and git history too.
  // Context shaping is not a guard: only [raw] turns it off.
  if (tags.has("all")) for (const tag of GRANT_OPENS.all!) tags.add(tag);
  return tags;
}

// The tags of the latest typed prompt, for this request alone.
function promptAllowTags(
  format: Format,
  body: Record<string, unknown>,
  session?: string | null,
): Set<string> {
  // null: a client the proxy cannot name (no session header). Which of its
  // text the user typed is unknown, so nothing it sends lifts masking.
  if (session === null) return new Set();
  const list =
    format === "responses"
      ? typeof body.input === "string"
        ? [{ role: "user", content: body.input }]
        : body.input
      : body.messages;
  if (!Array.isArray(list)) return new Set(session ? sessionTags.get(session) : undefined);
  const users: Message[] = [];
  let typed = "";
  for (const item of list) {
    if (!item || typeof item !== "object" || (item as { role?: unknown }).role !== "user") continue;
    // A tool-result turn with nothing typed beside it is not the latest
    // prompt: taken as one, it cancelled the typed tag at the first tool
    // call, so [allow-secrets] never reached a read.
    const blocks = typedBlocks((item as { content?: unknown }).content);
    if (blocks.length === 0) continue;
    // Typed text only: a system reminder quoting CLAUDE.md, or a pasted
    // fence, that mentions [allow-protected] is not the user asking for it.
    typed = userTypedText({ role: "user", content: blocks });
    users.push({ role: "user", content: blocks });
  }
  // A compacted history with no prompt left holds no tag either. It took over
  // the last prompt's, until the next one masked the same turns again.
  if (users.length === 0)
    return new Set(session && holdsTranscript(list) ? sessionTags.get(session) : undefined);
  const tags = latestAllowTags(users);
  // Proxy-only, like [allow-images]: the latest typed prompt decides, not a
  // tool-result turn, whatever tags that carries.
  // [raw] and [shape] turn context shaping off and on for the whole session,
  // and unlike the allow tags they do not follow the latest prompt: once the
  // user has asked for raw text, every later turn of that conversation is raw
  // until they ask for shaping again. The session's answer is remembered here
  // and only the typed text can change it, so a prompt that quotes a tag does
  // not (shape.ts, status.ts).
  if (PROTECTED_TAG.test(typed)) tags.add("protected");
  if (SEND_TAG.test(typed)) tags.add("send");
  for (const match of typed.matchAll(ONCE_TAG)) tags.add(`once:${match[1]!.toLowerCase()}`);
  if (session && !isSubagent(format, body))
    rememberTags(session, IMAGE_TAG.test(typed) ? new Set([...tags, "images"]) : tags);
  return tags;
}

// ── tags per turn ───────────────────────────────────────────────────────────
// What a tag let through stays through. Each history item is masked under the
// tags of the typed prompt it follows and the session grants held then, not
// under the latest prompt's. On 10-14 an [allow-pii] read went upstream whole;
// the next plain prompt withheld it again, and the agent, its own answer now
// contradicted by its history, called that answer made up. Taking a turn back
// hides nothing (the provider has it) and rewrites the cached prefix from it.
// Images keep earlier turns as sent the same way (withholdImages).
const CONTENT_TAGS = new Set(["all", "pii", "secret"]);

// The tags each item of the request's history is masked under, or undefined
// when the request has no such history or comes from a client the proxy
// cannot name (nothing it sends lifts masking). An item before any typed
// prompt (a compacted history's summary) takes no prompt's tags: under the
// request's, each prompt with another tag rewrote the prefix from there. A
// conversation written out to be summarized is all there is, and takes them.
export function turnTags(
  format: Format,
  body: Record<string, unknown>,
  tags: Set<string>,
  session?: string | null,
  granted: readonly string[] = [],
): Array<Set<string>> | undefined {
  const list = format === "responses" ? body.input : body.messages;
  if (!Array.isArray(list) || session === null) return undefined;
  // A route grant covers every turn, as the proxy's own text: the model on
  // that route is trusted with all of it, not only the latest prompt.
  const kept = [...tags].filter((tag) => !CONTENT_TAGS.has(tag));
  for (const grant of granted) kept.push(...(GRANT_OPENS[grant] ?? []));
  const grants = session ? grantsByTurn(list, session) : undefined;
  let prompt = holdsTranscript(list) ? tags : new Set<string>();
  return list.map((item, i) => {
    if (isHarnessItem(item)) return new Set(kept);
    prompt = promptTags(item) ?? prompt;
    const out = new Set([...kept, ...prompt]);
    for (const grant of grants?.[i] ?? []) for (const tag of GRANT_OPENS[grant]!) out.add(tag);
    if (out.has("all")) for (const tag of GRANT_OPENS.all!) out.add(tag);
    return out;
  });
}

// The agent's own text (system prompt, tool list, a system or developer
// message) is masked under no content tag. It holds the user's home path, so
// masking it under the latest prompt's tags changed the first block of the
// request whenever a grant came or went: on 11-19 [allow-pii:session] and
// [allow-pii:mask] each wrote a long conversation to the cache again.
// A tag lifts masking on what the user and tools said, not on the harness.
function harnessTags(tags: Set<string>): Set<string> {
  return new Set([...tags].filter((tag) => !CONTENT_TAGS.has(tag)));
}

function isHarnessItem(item: unknown): boolean {
  const role = (item as { role?: unknown } | null)?.role;
  return role === "system" || role === "developer";
}

// Under [allow-all] the conversation goes as typed, but the harness text is
// still masked as on every other request, so the prefix does not move.
function maskHarness(
  format: Format,
  body: Record<string, unknown>,
  tags: Set<string>,
): { body: Record<string, unknown>; hits: number } {
  const key = format === "gemini" ? "contents" : format === "responses" ? "input" : "messages";
  const at = harnessTags(tags);
  const { [key]: list, ...rest } = body;
  const top = redactValue(rest, at, undefined, undefined, [], true);
  let hits = top.hits;
  const out = top.value as Record<string, unknown>;
  if (list === undefined) return { body: out, hits };
  out[key] = !Array.isArray(list)
    ? list
    : list.map((item, i) => {
        if (!isHarnessItem(item)) return item;
        const result = redactValue(item, at, undefined, undefined, [key, i], true);
        hits += result.hits;
        return result.value;
      });
  return { body: out, hits };
}

// The content tags of the prompt one item holds, or undefined when it holds
// none, as in promptAllowTags.
function promptTags(item: unknown): Set<string> | undefined {
  if (!item || typeof item !== "object") return undefined;
  const entry = item as { role?: unknown; content?: unknown };
  if (entry.role !== "user") return undefined;
  const blocks = typedBlocks(entry.content);
  if (blocks.length === 0) return undefined;
  return latestAllowTags([{ role: "user", content: blocks }]);
}

// The session grants held at each item. The session's memory holds them as of
// the end of this history, so a grant the history names starts from what its
// first tag implies: one ended by :mask was held, one opened by :session was
// not, and one first ended by [mask] is taken as not held, being unknown.
function grantsByTurn(list: unknown[], session: string): Array<Set<string>> {
  const items = list.map(typedGrants);
  const decided = new Set<string>();
  const held = new Set<string>();
  for (const { grant, on } of items.flat()) {
    if (grant === undefined) {
      for (const name of Object.keys(GRANT_OPENS)) decided.add(name);
    } else if (!decided.has(grant)) {
      decided.add(grant);
      if (!on) held.add(grant);
    }
  }
  for (const grant of sessionGrants.get(session) ?? []) if (!decided.has(grant)) held.add(grant);
  return items.map((tags) => {
    for (const { grant, on } of tags) {
      if (grant === undefined) held.clear();
      else if (on) held.add(grant);
      else held.delete(grant);
    }
    return new Set(held);
  });
}

// Typed user prompts in a request, for the badges' per-turn count. Turns
// holding tool results are not prompts, even with harness text beside them.
export function typedPromptCount(format: Format, body: Record<string, unknown>): number {
  if (format === "gemini") return typedPromptCount("anthropic", geminiView(body));
  const list = format === "responses" ? body.input : body.messages;
  if (!Array.isArray(list)) return typeof list === "string" ? 1 : 0;
  return list.filter((item) => {
    if (!item || typeof item !== "object" || (item as { role?: unknown }).role !== "user")
      return false;
    const content = (item as { content?: unknown }).content;
    if (
      Array.isArray(content) &&
      content.some((block) => (block as { type?: unknown } | null)?.type === "tool_result")
    )
      return false;
    return promptBlocks(content).length > 0;
  }).length;
}

// ── request redaction ───────────────────────────────────────────────────────

// Anthropic block fields that are wire identifiers or signed model output.
// Thinking is signed: one changed character fails the whole request. It is the
// provider's own output, so nothing in it is news to the provider.
const ANTHROPIC_OPAQUE_BLOCKS = new Set(["thinking", "redacted_thinking"]);
const ANTHROPIC_ID_KEYS = new Set(["id", "tool_use_id", "name", "signature", "cache_control"]);

function redactAnthropicBlock(
  block: unknown,
  tags: Set<string>,
  location: Array<string | number>,
): { value: unknown; hits: number } {
  if (!block || typeof block !== "object" || Array.isArray(block))
    return redactValue(block, tags, undefined, undefined, location, true);
  const record = block as Record<string, unknown>;
  if (typeof record.type === "string" && ANTHROPIC_OPAQUE_BLOCKS.has(record.type))
    return { value: block, hits: 0 };
  let hits = 0;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    if (ANTHROPIC_ID_KEYS.has(key) && (typeof value === "string" || key === "cache_control")) {
      out[key] = value;
      continue;
    }
    const result = redactValue(value, tags, key, record, [...location, key], true);
    hits += result.hits;
    out[key] = result.value;
  }
  return { value: out, hits };
}

// Typed user text gets prompt-scoped generalize rules too; tool output, files
// and model text do not, so files using those words stay readable. Anthropic
// user turns also carry tool_result blocks, which are not typed.
function typed<T>(user: boolean, scan: () => T): T {
  return user ? asUserText(scan) : scan();
}

function redactAnthropic(
  body: Record<string, unknown>,
  tags: Set<string>,
  turns?: Array<Set<string>>,
): { value: Record<string, unknown>; hits: number } {
  const { messages, ...rest } = body;
  const top = redactValue(rest, harnessTags(tags), undefined, undefined, [], true);
  let hits = top.hits;
  const out = top.value as Record<string, unknown>;
  if (Array.isArray(messages)) {
    out.messages = messages.map((message, i) => {
      if (!message || typeof message !== "object") return message;
      const at = turns?.[i] ?? tags;
      const { content, ...fields } = message as Record<string, unknown>;
      // Fields beside content (a name, an unknown extension) are scanned too.
      const scanned = redactValue(fields, at, undefined, undefined, ["messages", i], true);
      hits += scanned.hits;
      const next = scanned.value as Record<string, unknown>;
      const user = fields.role === "user";
      const replayed =
        !user && typeof content === "string" ? replayOriginal("text", content) : undefined;
      if (replayed !== undefined) {
        next.content = replayed;
      } else if (typeof content === "string") {
        const result = typed(user, () =>
          redactValue(
            content,
            at,
            "content",
            message as Record<string, unknown>,
            ["messages", i, "content"],
            true,
          ),
        );
        hits += result.hits;
        next.content = result.value;
      } else if (Array.isArray(content)) {
        next.content = content.map((block, j) => {
          const replayed = user ? undefined : replayAnthropicBlock(block);
          if (replayed !== undefined) return replayed;
          const text = user && (block as { type?: unknown } | null)?.type === "text";
          const result = typed(text, () =>
            redactAnthropicBlock(block, at, ["messages", i, "content", j]),
          );
          hits += result.hits;
          return result.value;
        });
      } else if (content !== undefined) {
        const result = redactValue(
          content,
          at,
          "content",
          undefined,
          ["messages", i, "content"],
          true,
        );
        hits += result.hits;
        next.content = result.value;
      }
      return next;
    });
  } else if (messages !== undefined) {
    // Not a list: no turn structure to read, so every value is scanned.
    const result = redactValue(messages, tags, "messages", undefined, ["messages"], true);
    hits += result.hits;
    out.messages = result.value;
  }
  return { value: out, hits };
}

// The model's own turns, as the provider sent them (replay.ts). Undefined
// when the harness's copy is not a recorded one.
function replayAnthropicBlock(block: unknown): unknown {
  if (!block || typeof block !== "object") return undefined;
  const record = block as Record<string, unknown>;
  if (record.type === "text" && typeof record.text === "string") {
    const text = replayOriginal("text", record.text);
    return text === undefined ? undefined : { ...record, text };
  }
  if (record.type === "tool_use") {
    const harness = argsKey(record.input);
    const original = harness === undefined ? undefined : replayOriginal("args", harness);
    return original === undefined ? undefined : { ...record, input: JSON.parse(original) };
  }
  return undefined;
}

// A Chat assistant message or a Responses function call with every
// replayable part put back and every other part redacted. Undefined when
// nothing replays, so the item takes the ordinary walk.
function replayOpenAiItem(
  item: Record<string, unknown>,
  tags: Set<string>,
  location: Array<string | number>,
): { value: unknown; hits: number } | undefined {
  let replays = 0;
  let hits = 0;
  const redact = (
    value: unknown,
    at: Array<string | number>,
    key?: string,
    parent?: Record<string, unknown>,
  ) => {
    const result = redactValue(value, tags, key, parent, at, true);
    hits += result.hits;
    return result.value;
  };
  const replay = (kind: "text" | "args", value: unknown): string | undefined => {
    const harness =
      kind === "text" ? (typeof value === "string" ? value : undefined) : argsKey(value);
    const original = harness === undefined ? undefined : replayOriginal(kind, harness);
    if (original !== undefined) replays++;
    return original;
  };
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(item)) {
    const at = [...location, key];
    if (key === "content" && typeof value === "string") {
      out[key] = replay("text", value) ?? redact(value, at, key, item);
    } else if (key === "content" && Array.isArray(value)) {
      out[key] = value.map((part, i) => {
        const record = part as { type?: unknown; text?: unknown } | null;
        const original =
          record?.type === "text" || record?.type === "output_text"
            ? replay("text", record.text)
            : undefined;
        return original === undefined ? redact(part, [...at, i]) : { ...record, text: original };
      });
    } else if (key === "tool_calls" && Array.isArray(value)) {
      out[key] = value.map((call, i) => {
        const { function: fn, ...fields } = (call ?? {}) as { function?: { arguments?: unknown } };
        const original =
          typeof fn?.arguments === "string" ? replay("args", fn.arguments) : undefined;
        if (original === undefined) return redact(call, [...at, i]);
        return {
          ...(redact(fields, [...at, i]) as Record<string, unknown>),
          function: { ...fn, arguments: original },
        };
      });
    } else if (key === "arguments" && typeof value === "string") {
      out[key] = replay("args", value) ?? redact(value, at, key, item);
    } else if (
      ["type", "role", "id", "call_id", "name"].includes(key) &&
      typeof value === "string"
    ) {
      out[key] = value;
    } else {
      out[key] = redact(value, at, key, item);
    }
  }
  return replays === 0 ? undefined : { value: out, hits };
}

// Chat messages and Responses input items: the same walk as the rest of the
// body, with user items scanned as typed text.
function redactOpenAi(
  format: Format,
  body: Record<string, unknown>,
  tags: Set<string>,
  turns?: Array<Set<string>>,
): { value: Record<string, unknown>; hits: number } {
  const key = format === "responses" ? "input" : "messages";
  const { [key]: list, ...rest } = body;
  const top = redactValue(rest, harnessTags(tags), undefined, undefined, [], true);
  let hits = top.hits;
  const out = top.value as Record<string, unknown>;
  if (Array.isArray(list)) {
    out[key] = list.map((item, i) => {
      const at = turns?.[i] ?? tags;
      const record = item as Record<string, unknown> | null;
      if (
        record &&
        typeof record === "object" &&
        (record.role === "assistant" || record.type === "function_call")
      ) {
        const replayed = replayOpenAiItem(record, at, [key, i]);
        if (replayed) {
          hits += replayed.hits;
          return replayed.value;
        }
      }
      const user =
        !!item && typeof item === "object" && (item as { role?: unknown }).role === "user";
      const result = typed(user, () => redactValue(item, at, undefined, undefined, [key, i], true));
      hits += result.hits;
      return result.value;
    });
  } else {
    const result = typed(true, () => redactValue(list, tags, key, body, [key], true));
    hits += result.hits;
    if (list !== undefined) out[key] = result.value;
  }
  return { value: out, hits };
}

// Gemini turns: the same walk, with the model's thought parts passed as they
// came (signed, and the provider's own output, like Anthropic thinking), wire
// names and ids kept, the model's text and arguments replayed as the provider
// sent them, and the user's text scanned as typed.
const GEMINI_KEPT_KEYS = new Set(["thoughtSignature", "name", "id", "mimeType"]);

function redactGemini(
  body: Record<string, unknown>,
  tags: Set<string>,
  turns?: Array<Set<string>>,
): { value: Record<string, unknown>; hits: number } {
  const { contents, ...rest } = body;
  const top = redactValue(rest, harnessTags(tags), undefined, undefined, [], true);
  let hits = top.hits;
  const out = top.value as Record<string, unknown>;
  if (!Array.isArray(contents)) {
    const result = redactValue(contents, tags, "contents", undefined, ["contents"], true);
    hits += result.hits;
    if (contents !== undefined) out.contents = result.value;
    return { value: out, hits };
  }
  out.contents = contents.map((turn, i) => {
    const at = turns?.[i] ?? tags;
    const record = turn as Record<string, unknown> | null;
    if (!record || typeof record !== "object" || !Array.isArray(record.parts)) {
      const result = redactValue(turn, at, undefined, undefined, ["contents", i], true);
      hits += result.hits;
      return result.value;
    }
    const { parts, ...fields } = record;
    const scanned = redactValue(fields, at, undefined, undefined, ["contents", i], true);
    hits += scanned.hits;
    const user = record.role !== "model";
    const next = (parts as unknown[]).map((part, j) => {
      const result = redactGeminiPart(part, user, at, ["contents", i, "parts", j]);
      hits += result.hits;
      return result.value;
    });
    return { ...(scanned.value as Record<string, unknown>), parts: next };
  });
  return { value: out, hits };
}

function redactGeminiPart(
  part: unknown,
  user: boolean,
  tags: Set<string>,
  location: Array<string | number>,
): { value: unknown; hits: number } {
  if (!part || typeof part !== "object" || Array.isArray(part))
    return redactValue(part, tags, undefined, undefined, location, true);
  const record = part as Record<string, unknown>;
  if (record.thought === true) return { value: part, hits: 0 };
  const replayed = user ? undefined : replayGeminiPart(record);
  if (replayed !== undefined) return { value: replayed, hits: 0 };
  let hits = 0;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    const at = [...location, key];
    if (GEMINI_KEPT_KEYS.has(key) && typeof value === "string") {
      out[key] = value;
    } else if (key === "functionCall" || key === "functionResponse") {
      const result = redactGeminiPart(value, false, tags, at);
      hits += result.hits;
      out[key] = result.value;
    } else {
      const text = user && key === "text";
      const result = typed(text, () => redactValue(value, tags, key, record, at, true));
      hits += result.hits;
      out[key] = result.value;
    }
  }
  return { value: out, hits };
}

// A model part as the provider sent it (replay.ts), or undefined when the
// harness's copy is not a recorded one.
function replayGeminiPart(record: Record<string, unknown>): unknown {
  if (typeof record.text === "string") {
    const text = replayOriginal("text", record.text);
    return text === undefined ? undefined : { ...record, text };
  }
  const call = record.functionCall as { args?: unknown } | undefined;
  if (!call || typeof call !== "object") return undefined;
  const harness = argsKey(call.args);
  const original = harness === undefined ? undefined : replayOriginal("args", harness);
  return original === undefined
    ? undefined
    : { ...record, functionCall: { ...call, args: JSON.parse(original) } };
}

// What one request's redaction did, by kind, for the status badges: distinct
// values masked (stand-ins and generalized words), tool results withheld as
// protected-file reads, search lines withheld from protected files, and
// inline images withheld, and runs of hidden text revealed (hidden.ts). hits
// counts findings instead, per text scanned.
export interface Counts {
  masked: number;
  files: number;
  lines: number;
  images: number;
  hidden?: number;
}

export function redactRequest(
  format: Format,
  body: Record<string, unknown>,
  session?: string | null,
  granted?: readonly string[],
): {
  body: Record<string, unknown>;
  hits: number;
  counts: Counts;
  tags: Set<string>;
  label: Label;
  unguarded: string[];
  strays?: Stray[];
  hidden?: HiddenAt[];
} {
  // Before anything reads the request: text no one could see, made visible.
  const revealed = revealHidden(format, body);
  body = revealed.body;
  // Before anything is redacted: what the tools really returned.
  const read = readable(format, body);
  const strays = strayStandIns(read.format, read.body);
  const asked = withEarnedTags(read.format, read.body, session, userHolds);
  const tags = requestAllowTags(read.format, asked, session, granted);
  const turns = turnTags(read.format, asked, tags, session, granted);
  requestDirs.set(tags, requestCwd(read.format, read.body));
  if (session) requestSessions.set(tags, session);
  const seen = seenInHistory(read.format, read.body, tags, turns);
  seen.outside ||= revealed.found.length > 0;
  const label = conversationLabel(seen, session);
  requestLabels.set(tags, label);
  rememberLiterals(read.format, read.body);
  if (format === "gemini" && Array.isArray(body.contents)) noteGeminiCalls(tags, body.contents);
  // A new stand-in must not equal a word the conversation already holds:
  // swap-back would turn that word into the real value.
  let corpus: string | undefined;
  aliases().setCorpus(() => (corpus ??= JSON.stringify(body)));
  try {
    const redacted = redactWithCorpus(format, body, tags, session, turns);
    noteHarnessChange(format, body, redacted.body);
    const hidden = revealed.found.reduce((sum, at) => sum + at.runs, 0);
    if (hidden > 0) redacted.counts.hidden = hidden;
    return {
      ...redacted,
      label,
      unguarded: unguardedTools(read.body.tools),
      strays,
      hidden: revealed.found,
    };
  } finally {
    aliases().setCorpus(undefined);
  }
}

// The agent's own instructions and tool list hold nothing of the user's, so a
// change there is the engine masking something ordinary. Once it did, for
// every request of every session: the word "run" was remembered from one
// tool call, and each cache was written again before anyone could tell the
// change was ours and not the agent's. Said once per change, with the first
// difference to read it by. A change a rule found is not said: the system
// prompt carries the user's home path and the tool list their hosts, and a
// rule masking those is the redaction working. A remembered value is what
// spread "run".
const harnessChanges = new Set<string>();

export function noteHarnessChange(
  format: Format,
  before: Record<string, unknown>,
  after: Record<string, unknown>,
): void {
  const field =
    format === "responses" ? "instructions" : format === "gemini" ? "systemInstruction" : "system";
  for (const key of [field, "tools"]) {
    if (before[key] === undefined) continue;
    const was = JSON.stringify(before[key]);
    const now = JSON.stringify(after[key]);
    if (was === now) continue;
    let at = 0;
    while (at < was.length && was[at] === now[at]) at++;
    const word = (text: string) => text.slice(at, at + 24).split(/[^\p{L}\p{N}_.@-]/u)[0];
    const change = `${key}: ${word(was) || "…"} -> ${word(now) || "…"}`;
    if (harnessChanges.has(change)) continue;
    if (harnessChanges.size < 64) harnessChanges.add(change);
    const rules = rulesAt(was, at);
    if (rules === undefined) continue;
    process.stderr.write(
      `ithildin: warning: redaction changed the agent's ${change} by ${rules} ` +
        `(masked a value it should not)\n`,
    );
  }
}

// What found what changed, when no rule did: a remembered value, or a scan
// that ran out of time and could not tell. Undefined when a rule found it.
// Scanned only for a change not seen before.
function rulesAt(text: string, at: number): string | undefined {
  let ids: string[];
  try {
    ids = scanRules(text)
      .filter((finding) => finding.start <= at && at < finding.end)
      .map((finding) => finding.ruleId);
  } catch {
    return "a rule (the scan ran out of time)";
  }
  return ids.length ? undefined : "no rule (a remembered value)";
}

function redactWithCorpus(
  format: Format,
  body: Record<string, unknown>,
  tags: Set<string>,
  session?: string | null,
  turns?: Array<Set<string>>,
): { body: Record<string, unknown>; hits: number; counts: Counts; tags: Set<string> } {
  // Each prompt's own tag, or the session's switch, decides its images; a
  // grant that opens them ([allow-all], with :session or not) lets all through.
  const images = tags.has("images")
    ? { body, hits: 0, session: true }
    : withholdImages(format, body, session);
  if (images.session) tags.add("images");
  // An earlier turn sent masked stays masked under a later [allow-all].
  if (tags.has("all") && (turns ?? []).every((turn) => turn.has("all"))) {
    const harness = withScanBudget(() =>
      collectValues(() => maskHarness(format, images.body, tags)),
    );
    return {
      body: explainBlocked(format, harness.result.body, session),
      hits: harness.result.hits + images.hits,
      counts: { masked: harness.values, files: 0, lines: 0, images: images.hits },
      tags,
    };
  }
  const stripped = images.body;
  const result = redactBody(format, stripped, tags, turns);
  return {
    body: explainBlocked(format, result.body, session),
    hits: result.hits + images.hits,
    counts: { ...result.counts, images: images.hits },
    tags,
  };
}

// ── invented stand-ins ──────────────────────────────────────────────────────
// A model that does not know what stand-ins are can take them for corruption.
// A local model rewrote a Jira report five times to "repair" its ticket
// stand-ins, then wrote a made-up stand-in as the whole file: nothing to swap
// back, so 13 bytes of stand-in replaced the report on disk.
//
// A file write or edit naming a stand-in the book cannot resolve, one that
// never appeared in real input either (a stand-in-shaped literal in a file or
// test is fine), does not run: its arguments are dropped, so the tool fails
// validation, and every later request shows that failure as standInBlocked.
// The notice says nothing about redaction (provider blindness, below).

// Stand-in-shaped text seen in real input: system prompts, typed prompts and
// tool results. The model's own turns do not count: they hold what it made up.
const seenLiterals = new Set<string>();
// Blocked call -> the notice its result is replaced with. Kept, not
// consumed: every later request carries the same failed result and must read
// the same. Protected changes (protect.ts) are blocked the same way.
const blockedCalls = new Map<string, string>();
const MAX_REMEMBERED = 50_000;
// Seeded hashes of the items whose literals are in seenLiterals.
const literalSources = new Set<number | bigint>();
const literalsHash = memoHash();

// The newest entry for a call id alone: /blocked and `ithildin check` know no
// session.
function newestBlocked(map: Map<string, string>, callId: string): string | undefined {
  let found = map.get(callId);
  for (const [key, value] of map) if (key.startsWith(`${callId}\0`)) found = value;
  return found;
}

// Why a call was blocked, for `ithildin check`.
export function blockedNotice(callId: string): string | undefined {
  return newestBlocked(blockedCalls, callId);
}

// The arguments a blocked call was written with, for /blocked. The harness
// gets the call with empty arguments, so its transcript lost what the model
// tried; a session reviewed later had to guess a dozen withheld commands.
// As the model wrote them, before any swap-back: stand-ins, nothing it was
// not already sent. Memory only and capped: not worth a disk copy.
const blockedInputs = new Map<string, string>();
const BLOCKED_INPUT_MAX = 4000;

export function blockedInput(callId: string): string | undefined {
  return newestBlocked(blockedInputs, callId);
}

function rememberBlockedInput(callId: string | undefined, args: unknown, tags: Set<string>): void {
  const key = callId && callKey(callId, requestSessions.get(tags));
  if (!key || !blockedCalls.has(key)) return;
  let text = typeof args === "string" ? args : JSON.stringify(args);
  if (text === undefined) return;
  if (text.length > BLOCKED_INPUT_MAX) text = `${text.slice(0, BLOCKED_INPUT_MAX)}…`;
  if (blockedInputs.size > MAX_REMEMBERED) blockedInputs.clear();
  blockedInputs.set(key, text);
}

function rememberLiterals(format: Format, body: Record<string, unknown>): void {
  const list = format === "responses" ? body.input : body.messages;
  const real = [
    format === "anthropic" ? body.system : format === "responses" ? body.instructions : undefined,
  ];
  if (Array.isArray(list)) {
    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      const record = item as Record<string, unknown>;
      if (
        record.role === "assistant" ||
        record.type === "function_call" ||
        record.type === "custom_tool_call" ||
        record.type === "reasoning" ||
        hostCall(record)
      )
        continue;
      real.push(record);
    }
  } else {
    real.push(list);
  }
  if (seenLiterals.size > MAX_REMEMBERED || literalSources.size > MAX_REMEMBERED) {
    seenLiterals.clear();
    literalSources.clear();
  }
  for (const value of real) {
    if (value === undefined) continue;
    const text = typeof value === "string" ? value : JSON.stringify(value);
    // Every request carries the conversation again: an item read before
    // added its literals then.
    const key = literalsHash(text);
    if (literalSources.has(key)) continue;
    literalSources.add(key);
    for (const match of aliasMatches(text)) seenLiterals.add(match.text);
  }
}

export function standInBlocked(tokens: string[]): string {
  return (
    `Not run: ${tokens.join(", ")} ${tokens.length === 1 ? "does" : "do"} not appear anywhere in ` +
    `this conversation, so nothing was written. Use values exactly as they appear in files and ` +
    `tool output; do not make up identifiers.`
  );
}

export function mangledBlocked(tokens: string[]): string {
  return (
    `Not run: ${tokens.join(", ")} ${tokens.length === 1 ? "is" : "are"} written differently ` +
    `from how ${tokens.length === 1 ? "it appears" : "they appear"} in this conversation, so ` +
    `nothing was written. Use each name exactly as it appears, with the same case, spacing and ` +
    `no suffix, or ask the user to include ${allowHint("pii")}.`
  );
}

// reachesNetwork is lexical: it knows the command uses the network, not where
// to, so the notice does not claim a host. A command that both edits files and
// talks to the network is the usual cause (an edit, then a curl to test it);
// split, the edit runs on its own.
export function egressBlocked(tokens: string[]): string {
  return (
    `Not run: this command uses the network and names ${tokens.join(", ")}, so nothing ran. ` +
    `If it also changes files, make that change in a separate command first, then run the ` +
    `network step on its own. The call shows no command because it was withheld, not because ` +
    `it was empty: do not send it again. Ask the user before sending these values off the ` +
    `machine; to permit it, they can include ${allowHint("pii")}.`
  );
}

// What a harness holds for a refused call: nothing, in the call's shape.
function emptyInput(input: unknown): boolean {
  if (input === undefined || input === null || input === "") return true;
  if (typeof input !== "object") return false;
  return Object.entries(input).every(
    ([key, value]) =>
      key === "type" || value === "" || (Array.isArray(value) && value.length === 0),
  );
}

function explainBlocked(
  format: Format,
  body: Record<string, unknown>,
  session?: string | null,
): Record<string, unknown> {
  const key = listKey(format);
  const list = body[key];
  if (!Array.isArray(list)) return body;
  if (blockedCalls.size === 0) return body;
  const read = readable(format, body);
  const callsFor = callsByResult(read.format, read.body[listKey(read.format)] as unknown[]);
  const counter = { hits: 0 };
  const explain = (id: unknown, content: unknown, index: number): unknown => {
    const text = blockedCalls.get(callKey(String(id), session));
    if (text === undefined) return content;
    // A numbered call with arguments ran: a refused call had its id before. No
    // call at all: the history was cut, or the server keeps it.
    const calls = UNIQUE_ID.test(String(id)) ? [] : callsFor(id, index);
    if (!calls.every((call) => emptyInput(call.input))) return content;
    counter.hits++;
    return text;
  };
  const replaced = mapToolResults(format, list, counter, explain, { is_error: true });
  return counter.hits === 0 ? body : { ...body, [key]: replaced };
}

// Query parameter values, scanned like body strings. API query strings are
// flags (?beta=true), so this rarely finds anything, but a URL is sent too.
// Query parameters passed as they are, like PASSED_HEADERS: Gemini and Azure
// take the user's key in the query, where masking it fails the call.
const PASSED_QUERY = new Set(["key", "api-key", "api_key", "api-version", "alt"]);

export function redactQuery(
  search: string,
  tags: Set<string>,
): { search: string; hits: number; values: number } {
  if (search === "" || search === "?" || tags.has("all")) return { search, hits: 0, values: 0 };
  const params = new URLSearchParams(search);
  // Rebuilt pair by pair: set() on a hit collapsed a repeated key.
  const out = new URLSearchParams();
  let hits = 0;
  const { values } = collectValues(() =>
    withScanBudget(() => {
      for (const [name, value] of params) {
        if (PASSED_QUERY.has(name.toLowerCase())) {
          out.append(name, value);
          continue;
        }
        const result = redactValue(value, tags, name, undefined, ["query", name], true);
        hits += result.hits;
        out.append(name, result.hits === 0 ? value : String(result.value));
      }
    }),
  );
  return hits === 0 ? { search, hits, values } : { search: `?${out}`, hits, values };
}

// Provider object ids (msgbatch_013Zva…, resp_67cb…) look random enough to
// read as a credential, and a rewritten one only breaks the call.
const PROVIDER_ID =
  /^(?:msgbatch|msg|batch|resp|file|toolu|call|run|thread|asst|chatcmpl|ft|vs)[-_][A-Za-z0-9]+$/;

// Path segments, scanned like query values: the path after the route goes
// upstream too, and GET and HEAD carry no body to catch a value in. A segment
// that is not valid percent-encoding is scanned as it is.
export function redactPath(
  rest: string,
  tags: Set<string>,
): { path: string; hits: number; values: number } {
  if (rest === "" || rest === "/" || tags.has("all")) return { path: rest, hits: 0, values: 0 };
  let hits = 0;
  const { result: segments, values } = collectValues(() =>
    withScanBudget(() =>
      rest.split("/").map((segment, index) => {
        if (segment === "" || PROVIDER_ID.test(segment)) return segment;
        const decoded = decodeSegment(segment);
        const result = redactValue(decoded, tags, "path", undefined, ["path", index], true);
        hits += result.hits;
        return result.hits === 0 ? segment : encodeURIComponent(String(result.value));
      }),
    ),
  );
  return { path: hits === 0 ? rest : segments.join("/"), hits, values };
}

function decodeSegment(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

// Request headers the agent sends to its own provider: the user's credentials
// for it (masked, the provider refuses the call), protocol fields, and the
// session ids harnesses make up (server.ts SESSION_HEADERS), which providers
// route a session's cache by: a scan out of time withheld one whole, so the
// request went to another cache under "[ithildin: omitted …]" (proxy/sim,
// ITHILDIN_SIM_STARVE).
const PASSED_HEADERS = new Set([
  "authorization",
  "x-api-key",
  "api-key",
  "x-goog-api-key",
  "cookie",
  "content-type",
  "accept",
  "anthropic-version",
  "anthropic-beta",
  "x-claude-code-session-id",
  "x-opencode-session",
  "x-session-affinity",
  "session_id",
  "session-id",
]);

// Header values, scanned like query values: a user agent, an X-* header a
// harness or plugin adds. Changed in place.
export function redactHeaders(
  headers: Headers,
  tags: Set<string>,
): { hits: number; values: number } {
  if (tags.has("all")) return { hits: 0, values: 0 };
  let hits = 0;
  const { values } = collectValues(() =>
    withScanBudget(() => {
      for (const [name, value] of [...headers]) {
        if (PASSED_HEADERS.has(name)) continue;
        const result = redactValue(value, tags, name, undefined, ["headers", name], true);
        if (result.hits === 0) continue;
        hits += result.hits;
        headers.set(name, String(result.value));
      }
    }),
  );
  return { hits, values };
}

// One scan envelope per request. Split out so tests can set the allow tags.
// turns: the tags each history item is masked under (turnTags); without
// them, every item takes tags.
export function redactBody(
  format: Format,
  body: Record<string, unknown>,
  tags: Set<string>,
  turns?: Array<Set<string>>,
): { body: Record<string, unknown>; hits: number; counts: Counts } {
  return withScanBudget(() => {
    const withheld = withholdSecretReads(format, body, tags, turns);
    const { result, values } = collectValues(() =>
      format === "anthropic"
        ? redactAnthropic(withheld.body, tags, turns)
        : format === "gemini"
          ? redactGemini(withheld.body, tags, turns)
          : redactOpenAi(format, withheld.body, tags, turns),
    );
    const counts = {
      masked: values,
      files: withheld.files,
      lines: withheld.hits - withheld.files,
      images: 0,
    };
    return { body: result.value, hits: result.hits + withheld.hits, counts };
  });
}

// ── secret reads ────────────────────────────────────────────────────────────
// The tool runs on this machine; only what it returned travels. A result whose
// call read a secret file (.env, private keys, credentials) or Ithildin's
// own inventory is replaced whole: values in those files often have no shape
// the rules could find. The call itself stays, so the model knows what it ran.
// Results are matched to calls by id, which every format carries. Checked on
// the harness's real arguments, before redaction rewrites them.

export const WITHHELD_NOTICE =
  "Output withheld: this call read a protected file (.env, private keys, credentials), so its " +
  "contents are not shown. Work with such files through commands that do not print their values, " +
  `or ask the user to include ${allowHint("secrets")}.`;
// Ithildin's own config and inventory hold personal values, so [allow-pii]
// opens them, not [allow-secrets]. One notice for both sent the user around
// in circles typing a tag that could never work.
export const INVENTORY_NOTICE =
  "Output withheld: this call read a file of personal values, so its contents are not shown. If " +
  `you need to see it, ask the user to include ${allowHint("pii")}.`;

// The agent's working directory, from its system prompt (Claude: "Primary
// working directory:", Pi: "Current working directory:"). The latest mention
// wins: Claude reports a changed cwd in later user turns. Relative tool paths
// resolve against it, so links to secret files are followed from the right
// place. Falls back to $HOME. Tool results are never read, and the line must
// start a line, as the agents write it, so quoted prose does not move it.
const CWD_LINE = /^[ \t]*(?:- )?(?:Primary|Current) working directory: ([^\n]+)/gm;

export function requestCwd(format: Format, body: Record<string, unknown>): string {
  const texts: string[] = [];
  const add = (content: unknown) => {
    for (const block of textBlocks(content)) texts.push(block.text);
  };
  add(
    format === "anthropic" ? body.system : format === "responses" ? body.instructions : undefined,
  );
  const list = format === "responses" ? body.input : body.messages;
  if (Array.isArray(list)) {
    for (const item of list) {
      const role = (item as { role?: unknown } | null)?.role;
      if (role === "user" || role === "system" || role === "developer")
        add((item as { content?: unknown }).content);
    }
  }
  let cwd: string | undefined;
  for (const text of texts) for (const match of text.matchAll(CWD_LINE)) cwd = match[1]!.trim();
  try {
    if (cwd && path.isAbsolute(cwd) && statSync(cwd).isDirectory()) return cwd;
  } catch {
    // A stale or foreign cwd: fall through.
  }
  return process.env.HOME ?? process.cwd();
}

// The notice for a call that read something protected, or undefined.
function readsSecret(call: ToolCall, tags: Set<string>, cwd: string): string | undefined {
  const { name, input } = call;
  if (!input || typeof input !== "object" || Array.isArray(input)) return;
  const record = input as Record<string, unknown>;
  // A shell-shaped call reads like one whatever its name (tools.ts).
  const shell = shellCommand(record);
  const tool = shell !== undefined || BASH_TOOLS.has(name) ? "bash" : name;
  const command = shell ?? "";
  const targets = candidatePaths(record);
  const reads = callReads(call, tool, command, targets, cwd);
  if (reads.secret && !secretReadAllowed(tags)) return WITHHELD_NOTICE;
  if (reads.inventory && !inventoryReadAllowed(tags)) return INVENTORY_NOTICE;
  return undefined;
}

// What each call in the history reads, worked out once, the first time a
// request carries its result, and kept. Asked afresh, every request listed a
// directory for each word with a glob character in every command the session
// ever ran (regexes and heredoc code are full of them) and resolved every
// word as a path: 2.5 s a request in a long Claude Code session, all of it
// spent on calls whose answer had not changed. Kept, a result also cannot
// turn withheld later because of a file made after its call ran. Known by the
// call's id and all it named, so a reused id is asked again; tags still apply
// on every request.
const CALL_READS_MAX = 50_000;
const callReadsKnown = new Map<string, { secret: boolean; inventory: boolean }>();
function callReads(
  call: ToolCall,
  tool: string,
  command: string,
  targets: string[],
  cwd: string,
): { secret: boolean; inventory: boolean } {
  const ask = () => ({
    secret: blocksSecretAccess(tool, command, targets, NO_TAGS, cwd),
    inventory: blocksInventoryAccess(tool, command, targets, NO_TAGS, cwd),
  });
  if (typeof call.id !== "string" || call.id === "") return ask();
  const key = createHash("sha256")
    .update([call.id, tool, cwd, command, ...targets].join("\0"))
    .digest("base64");
  const known = callReadsKnown.get(key);
  if (known) return known;
  const reads = ask();
  if (callReadsKnown.size >= CALL_READS_MAX)
    callReadsKnown.delete(callReadsKnown.keys().next().value!);
  callReadsKnown.set(key, reads);
  return reads;
}

function parseArgs(json: unknown): unknown {
  if (typeof json !== "string") return json;
  try {
    return JSON.parse(json);
  } catch {
    return undefined;
  }
}

// itemId: the other id a host call's output may answer to.
type ToolCall = { id: unknown; name: string; input: unknown; itemId?: unknown };
// With the index of the item that holds it.
type PlacedCall = ToolCall & { at: number };

// Every tool call in a conversation, in each format's shape, with its
// arguments parsed.
function toolCalls(format: Format, list: unknown[]): ToolCall[] {
  const out: ToolCall[] = [];
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const record = item as Record<string, unknown>;
    if (format === "anthropic" && Array.isArray(record.content)) {
      for (const block of record.content as Array<Record<string, unknown>>) {
        if (block?.type === "tool_use")
          out.push({ id: block.id, name: localToolName(String(block.name)), input: block.input });
      }
    } else if (format === "chat" && Array.isArray(record.tool_calls)) {
      for (const call of record.tool_calls as Array<{
        id?: unknown;
        function?: { name?: unknown; arguments?: unknown };
      }>) {
        out.push({
          id: call?.id,
          name: localToolName(String(call?.function?.name)),
          input: parseArgs(call?.function?.arguments),
        });
      }
    } else if (
      format === "responses" &&
      (record.type === "function_call" || record.type === "custom_tool_call")
    ) {
      out.push({
        id: record.call_id,
        name: localToolName(String(record.name)),
        input: parseArgs(record.arguments ?? record.input),
      });
    } else if (format === "responses") {
      const call = hostCall(record);
      if (call) out.push({ ...call, id: record.call_id ?? record.id, itemId: record.id });
    }
  }
  return out;
}

// The calls a result at `index` may answer: those with its id in the nearest
// item before it. Some servers number calls from call_0 again each turn, and a
// later call is not what an earlier result came from.
function callsByResult(
  format: Format,
  list: unknown[],
): (id: unknown, index: number) => PlacedCall[] {
  const byId = new Map<string, PlacedCall[]>();
  list.forEach((item, at) => {
    for (const call of toolCalls(format, [item]))
      for (const id of new Set([String(call.id), String(call.itemId ?? call.id)])) {
        const calls = byId.get(id);
        if (calls) calls.push({ ...call, at });
        else byId.set(id, [{ ...call, at }]);
      }
  });
  return (id, index) => {
    const calls = byId.get(String(id)) ?? [];
    const nearest = calls.findLast((call) => call.at < index) ?? calls[0];
    return calls.filter((call) => call.at === nearest?.at);
  };
}

// The notice for a result whose call read something protected, judged with the
// tags of the turn that made the call.
function secretResults(
  format: Format,
  list: unknown[],
  tags: Set<string>,
  cwd: string,
  turns?: Array<Set<string>>,
): (id: unknown, index: number) => string | undefined {
  const callsFor = callsByResult(format, list);
  return (id, index) => {
    for (const call of callsFor(id, index)) {
      const notice = readsSecret(call, turns?.[call.at] ?? tags, cwd);
      if (notice) return notice;
    }
    return undefined;
  };
}

// Each tool call with the tags of the turn that made it: its result is let
// through or withheld as it was the first time it went.
function callsWithTags(
  format: Format,
  list: unknown[],
  tags: Set<string>,
  turns?: Array<Set<string>>,
): Array<{ call: ToolCall; tags: Set<string> }> {
  return list.flatMap((item, i) =>
    toolCalls(format, [item]).map((call) => ({ call, tags: turns?.[i] ?? tags })),
  );
}

// What the conversation's tool calls show, for its labels (trust.ts): an
// outside read; a secret file the model saw (its output let through by a
// tag) or a shell call copied; subagent answers.
function seenInHistory(
  format: Format,
  body: Record<string, unknown>,
  tags: Set<string>,
  turns?: Array<Set<string>>,
): Seen {
  const seen: Seen = { outside: false, secret: false, subagents: [] };
  const list = format === "responses" ? body.input : body.messages;
  if (!Array.isArray(list)) return seen;
  const cwd = requestDirs.get(tags) ?? process.env.HOME ?? process.cwd();
  for (const { call, tags: at } of callsWithTags(format, list, tags, turns)) {
    seen.outside ||= readsOutside(call.name, call.input);
    seen.outside ||= scriptCalls(call.name, call.input).some((c) => readsOutside(c.tool, c.args));
    if (!seen.secret && readsSecret(call, NO_TAGS, cwd))
      seen.secret = !readsSecret(call, at, cwd) || copiesData(call.input);
    if (SUBAGENT_TOOLS.has(call.name)) seen.subagents.push(String(call.id));
  }
  return seen;
}
const NO_TAGS = new Set<string>();

// ── stand-ins on disk ───────────────────────────────────────────────────────
// A stand-in in what a local tool read is a stand-in on disk. On 09-30 an
// agent wrote a script and ran curl in the same call; a networked command
// keeps its stand-ins, so the stand-in went into the file, and the script
// asked a real server for a name that does not exist. Once there, swap-back
// turns it into the real value whenever the model names it, so the model can
// neither see nor fix it. Logged for the user, never told to the model
// (provider blindness). Only the newest results are read, so each turns up
// once, and only file and shell tools': subagents and MCP tools are handed
// stand-ins on purpose and may echo them.
export interface Stray {
  standIn: string;
  tool: string;
  // The file a file tool read; a shell call's command holds real values.
  file?: string;
}

const STRAYS_MAX = 20;

// The last item the model wrote; everything after it came from tools.
function lastModelItem(list: unknown[]): number {
  for (let index = list.length - 1; index >= 0; index--) {
    const record = list[index] as Record<string, unknown> | null;
    if (!record || typeof record !== "object") continue;
    if (record.role === "assistant") return index;
    if (record.type === "function_call" || record.type === "custom_tool_call") return index;
    if (hostCall(record)) return index;
  }
  return -1;
}

function resultText(content: unknown): string {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content
    .map((block) => (typeof block?.text === "string" ? (block.text as string) : ""))
    .join("\n");
}

function readFile(input: unknown): string | undefined {
  if (!input || typeof input !== "object") return undefined;
  const record = input as Record<string, unknown>;
  const file = record.file_path ?? record.path ?? record.notebook_path;
  return typeof file === "string" ? file : undefined;
}

export function strayStandIns(format: Format, body: Record<string, unknown>): Stray[] {
  const list = format === "responses" ? body.input : body.messages;
  if (!Array.isArray(list)) return [];
  const start = lastModelItem(list) + 1;
  const tail = list.slice(start);
  if (!tail.length) return [];
  const callsFor = callsByResult(format, list);
  const strays: Stray[] = [];
  const seen = new Set<string>();
  mapToolResults(format, tail, { hits: 0 }, (id, content, index) => {
    const call = callsFor(id, start + index).at(-1);
    if (!call || (emptyInput(call.input) && blockedNotice(String(call.id)))) return content;
    if (!LOCAL_TOOLS.has(call.name) && !BASH_TOOLS.has(call.name)) return content;
    const file = BASH_TOOLS.has(call.name) ? undefined : readFile(call.input);
    for (const match of aliases().matches(resultText(content))) {
      const key = `${match.text}\0${file ?? ""}`;
      if (seen.has(key) || strays.length >= STRAYS_MAX) continue;
      seen.add(key);
      strays.push({ standIn: match.text, tool: call.name, ...(file ? { file } : {}) });
    }
    return content;
  });
  return strays;
}

// The conversation with every tool result passed through `result`, which
// counts what it changed in `counter.hits`. Unchanged items stay as they were.
function mapToolResults(
  format: Format,
  list: unknown[],
  counter: { hits: number },
  result: (id: unknown, content: unknown, index: number) => unknown,
  // Set on each Anthropic result that changed.
  mark: { is_error?: boolean } = {},
): unknown[] {
  if (format === "gemini")
    return mapGeminiResults(list, (id, content, index) => {
      const before = counter.hits;
      const out = result(id, content, index);
      return counter.hits > before ? out : undefined;
    });
  return list.map((item, index) => {
    if (!item || typeof item !== "object") return item;
    const record = item as Record<string, unknown>;
    const before = counter.hits;
    if (format === "anthropic" && Array.isArray(record.content)) {
      const content = (record.content as Array<Record<string, unknown>>).map((block) => {
        if (block?.type !== "tool_result") return block;
        const was = counter.hits;
        const content = result(block.tool_use_id, block.content, index);
        return counter.hits > was ? { ...block, content, ...mark } : block;
      });
      return counter.hits > before ? { ...record, content } : item;
    }
    if (format === "chat" && record.role === "tool") {
      const content = result(record.tool_call_id, record.content, index);
      return counter.hits > before ? { ...record, content } : item;
    }
    if (format === "responses") {
      const mapped = mapResponsesResult(record, (id, output) => result(id, output, index));
      return mapped && counter.hits > before ? mapped : item;
    }
    return item;
  });
}

// hits counts withheld results and withheld lines together; files, the
// results alone.
function withholdSecretReads(
  format: Format,
  body: Record<string, unknown>,
  tags: Set<string>,
  turns?: Array<Set<string>>,
): { body: Record<string, unknown>; hits: number; files: number } {
  const list = body[listKey(format)];
  if (!Array.isArray(list)) return { body, hits: 0, files: 0 };
  const read = readable(format, body);
  const cwd = requestCwd(read.format, read.body);
  const listed = secretListing(cwd);
  const calls = read.body[listKey(read.format)] as unknown[];
  const secret = secretResults(read.format, calls, tags, cwd, turns);
  const counter = { hits: 0, files: 0 };
  // A result is withheld whole, or has its secret-file search lines withheld.
  const result = (id: unknown, content: unknown, index: number): unknown => {
    const notice = secret(id, index);
    if (notice) {
      counter.hits++;
      counter.files++;
      return notice;
    }
    if (secretReadAllowed(turns?.[index] ?? tags)) return content;
    const lines = withholdSecretLines(content, listed);
    counter.hits += lines.hits;
    return lines.content;
  };
  const replaced = mapToolResults(format, list, counter, result);
  const { hits, files } = counter;
  return hits === 0
    ? { body, hits, files }
    : { body: { ...body, [listKey(format)]: replaced }, hits, files };
}

// Search output names a file on each line (grep -rn, rg: "path:12:text",
// context "path-12-text") or once above its rows (search_files, rg --heading:
// "path:" then "12:text"). A search over a directory reads secret files the
// call never named, so their lines are withheld one by one. Other output
// shapes are not recognized.
export const WITHHELD_LINE = "[protected-file line withheld]";
const GROUP_HEADER = /^(\S[^:]*):$/;
// search_files rows: "  12: text", "  12- context", "  12:5 text" (column);
// rg --heading: "12:text".
const GROUP_ROW = /^(\s*\d+(?::\d+)?[:-]?(?=\s)|\s*\d+[:-])/;
const FLAT_CONTEXT = /^(\S.*?)-\d+-/;

// Whether a listed path is a secret file, following links. A name with spaces
// counts only when it exists: "Loaded .env: 3 vars" is prose, not a path.
// Memoized per request: every line of every result is a candidate.
interface SecretListing {
  cwd: string;
  secret: (listed: string) => boolean;
}

function secretListing(cwd: string): SecretListing {
  const seen = new Map<string, boolean>();
  const secret = (listed: string): boolean => {
    let found = seen.get(listed);
    if (found === undefined) {
      found =
        (!/\s/.test(listed) || existsSync(path.resolve(cwd, listed))) && isSecretPath(listed, cwd);
      seen.set(listed, found);
    }
    return found;
  };
  return { cwd, secret };
}

// What each result's lines came to when first checked, per cwd. A request
// carries the conversation again, and a result already forwarded went out as
// decided then; checking it anew costs a path lookup per line and can only
// change what was sent before. Keyed by a seeded 64-bit hash.
const WITHHELD_MAX = 50_000;
const withheldHash = memoHash();
const withheldBefore = new Map<number | bigint, { text: string; hits: number }>();

function withholdLines(text: string, secret: SecretListing): { text: string; hits: number } {
  if (!text.includes(":") && !text.includes("-")) return { text, hits: 0 };
  const key = withheldHash(`${secret.cwd}\0${text}`);
  const before = withheldBefore.get(key);
  if (before) return before;
  if (withheldBefore.size >= WITHHELD_MAX) withheldBefore.clear();
  const out = checkLines(text, secret.secret);
  withheldBefore.set(key, out);
  return out;
}

const DIFF_GIT = /^diff --git a\/(\S+) b\/(\S+)/;
const DIFF_HDR = /^(---|\+\+\+) (?:[ab]\/)?(\S+)/;
const DIFF_META = new RegExp(
  String.raw`^(?:index |old mode |new mode |deleted file |new file |` +
    String.raw`similarity |rename |@@ |Binary files |\\ )`,
);

function checkLines(
  text: string,
  secret: (listed: string) => boolean,
): { text: string; hits: number } {
  let hits = 0;
  let group = false;
  let diffSecret = false;
  const lines = text.split("\n").map((line) => {
    const gitDiff = DIFF_GIT.exec(line);
    if (gitDiff) {
      diffSecret = secret(gitDiff[1]!) || secret(gitDiff[2]!);
      group = false;
      return line;
    }
    const diffHdr = DIFF_HDR.exec(line);
    if (diffHdr) {
      const target = diffHdr[2]!;
      const isSecret = target !== "/dev/null" && secret(target);
      diffSecret = diffHdr[1] === "---" ? isSecret : diffSecret || isSecret;
      group = false;
      return line;
    }
    if (diffSecret) {
      if (DIFF_META.test(line)) return line;
      if (line.length > 0 && (line[0] === "+" || line[0] === "-" || line[0] === " ")) {
        hits++;
        return `${line[0]} ${WITHHELD_LINE}`;
      }
      diffSecret = false;
    }
    // A header that is not a secret file may still be a flat line ending
    // in ":" (".env-3-KEY:"), so it falls through to the flat checks.
    const header = GROUP_HEADER.exec(line);
    if (header && secret(header[1]!)) {
      group = true;
      return line;
    }
    const row = GROUP_ROW.exec(line);
    if (row) {
      if (!group) return line;
      hits++;
      return `${row[1]} ${WITHHELD_LINE}`;
    }
    group = false;
    // Match lines put ":" after the path, context lines "-12-"; context text
    // can hold a ":" too, so both heads are checked.
    const colon = line.indexOf(":");
    const head = [colon > 0 ? line.slice(0, colon) : undefined, FLAT_CONTEXT.exec(line)?.[1]].find(
      (candidate) => candidate !== undefined && secret(candidate),
    );
    if (!head) return line;
    hits++;
    return `${head}: ${WITHHELD_LINE}`;
  });
  return hits === 0 ? { text, hits } : { text: lines.join("\n"), hits };
}

// Tool result content: a string, or text parts (Anthropic text blocks, chat
// text parts, Responses input_text).
function withholdSecretLines(
  content: unknown,
  secret: SecretListing,
): { content: unknown; hits: number } {
  if (typeof content === "string") {
    const out = withholdLines(content, secret);
    return { content: out.text, hits: out.hits };
  }
  if (!Array.isArray(content)) return { content, hits: 0 };
  let hits = 0;
  const parts = content.map((part) => {
    if (!part || typeof part !== "object" || typeof (part as { text?: unknown }).text !== "string")
      return part;
    const out = withholdLines((part as { text: string }).text, secret);
    hits += out.hits;
    return out.hits === 0 ? part : { ...part, text: out.text };
  });
  return hits === 0 ? { content, hits } : { content: parts, hits };
}

// ── images ──────────────────────────────────────────────────────────────────
// Images, PDFs and audio are opaque to the rules: a screenshot of a terminal
// or a scanned letter would reach the provider whole. Inline ones are
// replaced with a notice unless the prompt that brought them in carries
// [allow-images] (or [allow-all]): the user's own message for a pasted image,
// the latest typed prompt before it for one a tool read. Deciding per prompt,
// not per request, keeps earlier turns byte-stable, and so the prompt cache.
// Images by URL or uploaded file id are already the provider's to fetch.
//
// [allow-images:session] lets every image through from the prompt it is typed
// in until [allow-images:mask], [mask-images] or [mask], for the rest of the
// session. The history says when it was typed; the proxy remembers it per
// session for a history that no longer holds it (compacted). A client without
// a session header gets no switch.

export const IMAGE_NOTICE =
  "Image withheld: images and documents cannot be checked for sensitive values, so this one is " +
  "not shown. Ask the user to include [allow-images] in their prompt if you need to see it, " +
  "or [allow-images:session] for the rest of the session.";
const IMAGE_TAG = /\[allow-(?:images?|all)\]/i;
const SESSION_SWITCH = /\[(?:allow-images:(?:session|mask)|mask-images|mask)\]/gi;

// Each session's shaping switch, on the same terms as the image switch below:
// remembered per session, because the prompt that set it may be compacted out
// of the history, and decided only by what the user typed. [raw] and
// [shape:session] turn shaping off for the session, [shape] turns it back on.
// A session that has typed neither keeps the proxy's default.
const SHAPE_SWITCH = /\[(?:raw|shape(?::session)?)\]/gi;
const sessionShapes = new Map<string, boolean>();

function rememberShape(session: string, on: boolean) {
  if (sessionShapes.get(session) !== on) sessionsChanged = true;
  sessionShapes.delete(session);
  sessionShapes.set(session, on);
  if (sessionShapes.size > SESSION_TAGS_MAX)
    sessionShapes.delete(sessionShapes.keys().next().value!);
}

// Whether shaping is on for this session after this request, and whether the
// request named a session at all.
export function shapingSwitch(
  format: Format,
  body: Record<string, unknown>,
  session?: string | null,
): { on: boolean | undefined; session: boolean } {
  // A request that reached the proxy unscanned (an empty body, a GET) has no
  // object to read, and no session to remember a switch for.
  if (!body || typeof body !== "object") return { on: undefined, session: false };
  if (format === "gemini") return shapingSwitch("anthropic", geminiView(body), session);
  const key = format === "responses" ? "input" : "messages";
  const list = withEarnedTags(format, body, session, userHolds)[key];
  const id = session ?? undefined;
  if (!Array.isArray(list) || id === undefined) return { on: undefined, session: false };
  let decided: boolean | undefined;
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const entry = item as { role?: unknown; content?: unknown };
    if (entry.role !== "user") continue;
    const typed = userTypedText({ role: "user", content: typedBlocks(entry.content) });
    const last = [...typed.matchAll(SHAPE_SWITCH)].at(-1)?.[0];
    if (last !== undefined) decided = last.toLowerCase() === "[shape]";
  }
  const answer: boolean | undefined = decided;
  if (answer !== undefined && !isSubagent(format, body)) rememberShape(id, answer);
  return { on: sessionShapes.get(id), session: true };
}

// Each session's switch, for a history that no longer holds the prompt that
// set it. Oldest sessions go first.
const sessionImages = new Map<string, boolean>();

function rememberImages(session: string, on: boolean) {
  if (sessionImages.get(session) !== on) sessionsChanged = true;
  sessionImages.delete(session);
  sessionImages.set(session, on);
  if (sessionImages.size > SESSION_TAGS_MAX)
    sessionImages.delete(sessionImages.keys().next().value!);
}

// The switch a typed prompt sets, by its last tag, or undefined for none. Only
// what the user typed: a system reminder quoting the tag is not the user.
function imageSwitch(typed: Array<{ type: "text"; text: string }>): boolean | undefined {
  const text = userTypedText({ role: "user", content: typed });
  const last = [...text.matchAll(SESSION_SWITCH)].at(-1);
  return last ? last[0].toLowerCase() === "[allow-images:session]" : undefined;
}

// A data: URL, or an object naming one.
function isInlineData(value: unknown): boolean {
  const url = (value as { url?: unknown } | null | undefined)?.url ?? value;
  return typeof url === "string" && /^\s*data:/i.test(url);
}

// Anthropic image/document with a base64 source or a data: URL; chat
// image_url, file and input_audio parts; Responses input_image and input_file.
// engine/lib/image-payload.ts lets the same bytes through unscanned once allowed.
function isOpaqueBlock(block: Record<string, unknown>): boolean {
  // A Gemini part's inline bytes, which carry no type. The API takes both
  // spellings.
  const inline = block.inlineData ?? block.inline_data;
  if (inline && typeof inline === "object") return true;
  const source = block.source as { type?: unknown; url?: unknown } | undefined;
  switch (block.type) {
    case "image":
    case "audio":
    case "document":
      // An MCP result's own block, sent on as it came: data and mimeType.
      if (typeof block.data === "string" && typeof block.mimeType === "string") return true;
      return source?.type === "base64" || isInlineData(source?.url);
    case "image_url":
    case "input_image":
    case "computer_screenshot":
      return isInlineData(block.image_url);
    case "video_url":
      return isInlineData(block.video_url);
    case "file":
      return typeof (block.file as { file_data?: unknown } | undefined)?.file_data === "string";
    case "input_file":
      return typeof block.file_data === "string";
    case "input_audio":
      return true;
    default:
      return false;
  }
}

function withheldImage(format: Format): Record<string, unknown> {
  // A Gemini part is told apart by its one field, so it takes no type.
  if (format === "gemini") return { text: IMAGE_NOTICE };
  return { type: format === "responses" ? "input_text" : "text", text: IMAGE_NOTICE };
}

function replaceImages(value: unknown, format: Format, count: { hits: number }): unknown {
  if (Array.isArray(value)) {
    let changed = false;
    const out = value.map((item) => {
      const next = replaceImages(item, format, count);
      if (next !== item) changed = true;
      return next;
    });
    return changed ? out : value;
  }
  if (!value || typeof value !== "object") return value;
  const record = value as Record<string, unknown>;
  if (isOpaqueBlock(record)) {
    count.hits++;
    return withheldImage(format);
  }
  let changed = false;
  const out: Record<string, unknown> = {};
  for (const [key, child] of Object.entries(record)) {
    // Ollama /api/chat carries inline base64 images under message.images: string[].
    if (
      key === "images" &&
      Array.isArray(child) &&
      child.length > 0 &&
      child.every((entry) => typeof entry === "string")
    ) {
      count.hits += child.length;
      changed = true;
      continue;
    }
    out[key] = replaceImages(child, format, count);
    if (out[key] !== child) changed = true;
  }
  if (changed && "images" in record && !("images" in out)) {
    out.content =
      typeof out.content === "string" && out.content
        ? `${out.content}\n${IMAGE_NOTICE}`
        : IMAGE_NOTICE;
  }
  return changed ? out : value;
}

// `session`: whether the session's switch is on after this request.
export function withholdImages(
  format: Format,
  body: Record<string, unknown>,
  session?: string | null,
): { body: Record<string, unknown>; hits: number; session: boolean } {
  const key = listKey(format);
  const list = body[key];
  if (!Array.isArray(list)) {
    // A batch holds its conversations deeper (/v1/messages/batches). No prompt
    // is read there, so none can let an image through.
    const count = { hits: 0 };
    const out = replaceImages(body, format, count) as Record<string, unknown>;
    return { body: out, hits: count.hits, session: false };
  }
  const read = readable(format, body);
  // The typed prompt of each item, or none.
  const asked = withEarnedTags(read.format, read.body, session, userHolds);
  const prompts = (asked[listKey(read.format)] as unknown[]).map((item) => {
    if (!item || typeof item !== "object") return [];
    const record = item as { role?: unknown; content?: unknown };
    return record.role === "user" ? typedBlocks(record.content) : [];
  });
  const switches = session ? prompts.map((typed) => imageSwitch(typed)) : [];
  // A history that holds the switch decides alone, so earlier turns stay as
  // they went; one that does not starts where the session left off.
  let sticky = switches.some((on) => on !== undefined)
    ? false
    : Boolean(session && sessionImages.get(session));
  const count = { hits: 0 };
  let allowed = false;
  const out = list.map((item, i) => {
    if (!item || typeof item !== "object") return item;
    const typed = prompts[i]!;
    if (typed.length > 0) {
      sticky = switches[i] ?? sticky;
      allowed = IMAGE_TAG.test(userTypedText({ role: "user", content: typed }));
    }
    return allowed || sticky ? item : replaceImages(item, format, count);
  });
  if (session && !isSubagent(format, body)) rememberImages(session, sticky);
  const next = count.hits === 0 ? body : { ...body, [key]: out };
  return { body: next, hits: count.hits, session: sticky };
}

// ── allow tags stay in ──────────────────────────────────────────────────────
// The tags the user types are forwarded as typed. A model that sees
// "[allow-pii] mail Bob" knows the user lifted masking, and is not left
// guessing why a value came through whole or what the tag in a notice means.

// ── swap-back ───────────────────────────────────────────────────────────────
// Only tools that run on this machine get real values. Web tools and
// subagent prompts keep the stand-ins: a real value must not leave the
// machine through a tool the proxy cannot see into. MCP calls holding a
// stand-in are refused instead (swapArguments), unless [allow-pii].

// planSwapBack's tool vocabulary: "bash" gets the network-destination check,
// "codemode" checks the tools its script calls, "web_fetch" treats every
// position as egress.
function swapToolName(name: string, args?: unknown): string {
  if (BASH_TOOLS.has(name)) return "bash";
  if (name === CODE_TOOL) return CODE_TOOL;
  if (LOCAL_TOOLS.has(name)) return name;
  if (!isMcpTool(name) && shellCommand(args) !== undefined) return "bash";
  return "web_fetch";
}

type Swapped = { args: unknown; swapped: number; blocked?: boolean };

function block(callId: string | undefined, notice: string, tags: Set<string>): Swapped {
  reportActivity({ type: "blocked", notice, ...(callId ? { call: callId } : {}) });
  if (callId) {
    const key = callKey(callId, requestSessions.get(tags));
    if (blockedCalls.size > MAX_REMEMBERED) blockedCalls.clear();
    if (blockedCalls.get(key) !== notice) sessionsChanged = true;
    blockedCalls.set(key, notice);
  }
  return { args: {}, swapped: 0, blocked: true };
}

// The request's cwd, for protected paths named relative to it. Keyed by the
// request's tag set, the one thing every reply rewriter is handed.
const requestDirs = new WeakMap<Set<string>, string>();
// The request's conversation, for what a blocked call is kept under.
const requestSessions = new WeakMap<Set<string>, string>();
// The request's conversation labels (trust.ts).
const requestLabels = new WeakMap<Set<string>, Label>();

// ── one-call approvals ──────────────────────────────────────────────────────
// A guard's refusal names the call by an id, and [allow-once:<id>] typed by
// the user lets that call alone through the guards below, for that prompt.
// A tag would open every call of its kind; the id opens one. The id is a hash
// of the call as the model wrote it, so the same call sent again matches;
// whitespace in a command does not count.
//
// An agent cannot always repeat a call word for word: a trimmed context drops
// the text, and a retyped command differs by a character and gets a new id,
// so the user is asked again for every try. So the proxy keeps why each recent
// id was refused, and an approved id also lets through the next call refused
// for that same reason, once. Only the protected guard works this way: its
// change stays on this machine. A send or a secret read keeps the exact match,
// since a retyped call there could point somewhere else.
const refusals = new Map<string, string>();
const REFUSALS_MAX = 256;

function rememberRefusal(id: string, notice: string): void {
  if (!notice.includes(allowHint("protected"))) return;
  refusals.delete(id);
  refusals.set(id, notice);
  if (refusals.size > REFUSALS_MAX) refusals.delete(refusals.keys().next().value!);
}

// An approved id whose refusal had this reason, spent on first use.
function approvedForReason(notice: string, tags: Set<string>): boolean {
  for (const tag of tags) {
    if (!tag.startsWith("once:")) continue;
    const id = tag.slice("once:".length);
    if (refusals.get(id) !== notice) continue;
    refusals.delete(id);
    return true;
  }
  return false;
}

export function callApproval(toolName: string, args: unknown): string {
  const command = shellCommand(args);
  const text =
    command !== undefined ? command.trim().replace(/\s+/g, " ") : JSON.stringify(args ?? null);
  return createHash("sha256").update(`${toolName}\0${text}`).digest("hex").slice(0, 8);
}

export function approvalHint(notice: string, id: string): string {
  return `${notice} To allow only this call, the user can include [allow-once:${id}] instead.`;
}

type PlannedSwap = Swapped & { resolved?: Resolved[]; record?: boolean };

function commitSwap(originalArgs: unknown, result: PlannedSwap): Swapped {
  if (result.record) {
    const harness = argsKey(result.swapped === 0 ? originalArgs : result.args);
    const original = argsKey(originalArgs);
    if (harness !== undefined && original !== undefined) recordOriginal("args", harness, original);
    for (const resolved of result.resolved ?? []) rememberSwapped(resolved.value, resolved.ruleId);
  }
  return { args: result.args, swapped: result.swapped };
}

// Checked on the arguments as written and as swapped: a path may hold a
// stand-in (a home directory) that only its real value resolves.
export function swapToolArguments(
  rawName: string,
  args: unknown,
  tags: Set<string>,
  callId?: string,
): Swapped {
  const toolName = localToolName(rawName);
  // Before the swap, and whatever the alias style: the note is this proxy's
  // own, and nothing in it is worth swapping.
  if (holdsInputNote(args)) return block(callId, NOTE_AS_INPUT, tags);
  const result = swapArguments(toolName, args, tags, callId);
  if (result.blocked) {
    rememberBlockedInput(callId, args, tags);
    return result;
  }
  const id = callApproval(toolName, args);
  if (tags.has(`once:${id}`)) return commitSwap(args, result);
  // A script's own calls are judged as calls of their own.
  let notice = guardNotice(toolName, args, result, tags);
  for (const call of scriptCalls(toolName, args))
    notice ??= guardNotice(call.tool, call.args, { args: call.args, swapped: 0 }, tags);
  if (!notice || approvedForReason(notice, tags)) return commitSwap(args, result);
  rememberRefusal(id, notice);
  const blocked = block(callId, approvalHint(notice, id), tags);
  rememberBlockedInput(callId, args, tags);
  return blocked;
}

// Why the guards refuse a call, or undefined when they let it run.
function guardNotice(
  toolName: string,
  args: unknown,
  result: Swapped,
  tags: Set<string>,
): string | undefined {
  const cwd = requestDirs.get(tags) ?? process.env.HOME ?? process.cwd();
  if (sendsSecret(toolName, args, tags, cwd) || sendsSecret(toolName, result.args, tags, cwd))
    return SECRET_SENT;
  const label = requestLabels.get(tags);
  if (
    (label?.private || label?.untrusted) &&
    !tags.has("send") &&
    !tags.has("all") &&
    (sendsOut(toolName, args, label.private) || sendsOut(toolName, result.args, label.private))
  )
    return label.private ? PRIVATE_SEND : UNTRUSTED_SEND;
  if (!tags.has("pii") && !tags.has("all") && unmasksText(args)) return UNMASK_BLOCKED;
  if (!tags.has("pii") && !tags.has("all") && spellsMasked(args, aliases().values()))
    return SPELLED_BLOCKED;
  if (!tags.has("secret") && !tags.has("all") && spellsMasked(args, secretValues()))
    return SPELLED_BLOCKED;
  if (tags.has("protected")) return undefined;
  const found =
    protectedFinding(toolName, args, cwd) ??
    (result.swapped > 0 ? protectedFinding(toolName, result.args, cwd) : undefined);
  return found ? protectedBlocked(found.kind, found.remedy) : undefined;
}

export const SECRET_SENT =
  "Not run: this command reads a file that holds secrets and talks to the network, so its " +
  "contents could leave the machine. Run the network step without the file, or ask the user " +
  `to include ${allowHint("secrets")}.`;

// A shell command that reads a secret file and runs a network client: its
// result would be withheld, but by then the data has gone. Lifted by the
// same tags that let the read's output through.
function sendsSecret(toolName: string, args: unknown, tags: Set<string>, cwd: string): boolean {
  if (!args || typeof args !== "object" || Array.isArray(args)) return false;
  const record = args as Record<string, unknown>;
  const command = shellCommand(record);
  if (command === undefined && !BASH_TOOLS.has(toolName)) return false;
  if (command === undefined || !reachesNetwork(command)) return false;
  return blocksSecretAccess("bash", command, candidatePaths(record), tags, cwd);
}

// Every string in a value, as written: JSON escapes glued a newline's n to

// the word after it.
function stringsOf(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (Array.isArray(value)) return value.flatMap(stringsOf);
  if (value && typeof value === "object") return Object.values(value).flatMap(stringsOf);
  return [];
}

function swapArguments(
  toolName: string,
  args: unknown,
  tags: Set<string>,
  callId?: string,
): PlannedSwap {
  if (aliasStyle() !== "stand-ins") return { args, swapped: 0 };
  const swap = planSwapBack(
    swapToolName(toolName, args),
    args,
    aliases(),
    tags.has("pii") || tags.has("all"),
  );
  // Old hash-like shapes: stand-ins now look real, so a model that writes a
  // label and six hex digits copied them from an older transcript or made
  // them up.
  // By shape, like the guards: a write by any name, or a shell call that
  // writes (cat > notes.txt <<EOF).
  const writes = writeTargets(toolName, args) !== undefined || shellWrites(args);
  const invented = writes
    ? [...new Set(stringsOf(args).flatMap(aliasSpans))].filter(
        (token) => !seenLiterals.has(token) && !aliases().isStandIn(token),
      )
    : [];
  if (invented.length > 0) return block(callId, standInBlocked(invented), tags);
  // A stand-in the model reworded (Genes, makayla-gene) is not swapped back,
  // so the write would leave a placeholder in the file.
  const mangled =
    writes && !tags.has("pii") && !tags.has("all")
      ? [...new Set(stringsOf(swap.input).flatMap((text) => aliases().mangled(text)))]
      : [];
  if (mangled.length > 0) return block(callId, mangledBlocked(mangled), tags);
  // A shell command sending a stand-in somewhere other than the user's own
  // hosts: swapped, the real value leaves; unswapped, the call does the
  // wrong thing. An MCP server may drive real infrastructure or post to
  // real people: a stand-in name, address or IP it keeps is silently
  // written into a firewall rule or a message. Its destination is unknown,
  // so any stand-in the book resolves is refused, not only IPs, rather than
  // restored or sent as is. Web searches still work with the text as shown.
  if (swap.egress.length > 0) {
    if (swapToolName(toolName, args) === "bash")
      return block(callId, egressBlocked([...new Set(swap.egress)]), tags);
    if (isMcpTool(toolName))
      return block(
        callId,
        "Not run: this call contains substituted values that this tool cannot use safely. " +
          "Use existing object or network IDs instead of typed addresses or names, or ask " +
          `the user to include ${allowHint("pii")}.`,
        tags,
      );
  }
  // Swap per span. A stand-in the book cannot resolve (often a stand-in-shaped
  // literal in source or docs), or one bound off the machine, stays a stand-in
  // in swap.input: that span fails on a name that does not exist rather than
  // leaking the value, while resolved spans beside it still get real values.
  if (swap.resolved.length === 0) return { args, swapped: 0, record: true };
  return { args: swap.input, swapped: swap.resolved.length, resolved: swap.resolved, record: true };
}

// Reply text the model wrote. It goes to the harness on this machine, not a
// tool, so every stand-in the book knows is swapped and none counts as egress.
// The next request redacts it again: rememberSwapped makes the real value
// re-detectable, and the persistent key gives it the same stand-in, so the
// provider sees the bytes it wrote and the prompt cache holds.
export function swapText(text: string, tags: Set<string>): { text: string; swapped: number } {
  if (aliasStyle() !== "stand-ins" || text === "") return { text, swapped: 0 };
  const swap = planSwapBack(REPLY_TEXT, text, aliases(), tags.has("pii") || tags.has("all"));
  if (swap.resolved.length === 0) return { text, swapped: 0 };
  for (const resolved of swap.resolved) rememberSwapped(resolved.value, resolved.ruleId);
  return { text: swap.input as string, swapped: swap.resolved.length };
}

// The parts of these texts a chat had masked, as written there: the real value
// or a stand-in that was not swapped back. The caller learns nothing it did not
// send, so a harness can mark them without being given the values.
export function maskedParts(standIns: readonly string[], texts: readonly string[]): string[] {
  const text = texts.join("\n");
  const lower = text.toLowerCase();
  const known = standIns
    .flatMap((standIn) => [standIn, aliases().valueOf(standIn) ?? ""])
    .filter((value) => value.trim().length > 2 && lower.includes(value.toLowerCase()))
    .sort((a, b) => b.length - a.length)
    .map((value) => value.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&"));
  if (known.length === 0) return [];
  const whole = `(?<![\\p{L}\\p{N}])(?:${known.join("|")})(?![\\p{L}\\p{N}])`;
  return [...new Set(text.match(new RegExp(whole, "giu")) ?? [])];
}

// A whole reply block: swapped, and recorded so the next request gives the
// model back exactly what it wrote (replay.ts).
export function swapWholeText(text: string, tags: Set<string>): { text: string; swapped: number } {
  const result = swapText(text, tags);
  if (text !== "") recordOriginal("text", result.text, text);
  return result;
}

// A freeform call's raw input (Responses custom tools: Codex apply_patch).
export function swapToolInput(
  toolName: string,
  input: string,
  tags: Set<string>,
  callId?: string,
): { input: string; swapped: number } {
  const result = swapToolArguments(toolName, input, tags, callId);
  if (result.blocked) return { input: "", swapped: 0 };
  return { input: result.args as string, swapped: result.swapped };
}

// Arguments as a JSON string (OpenAI shapes, Anthropic streaming).
export const UNREADABLE_CALL =
  "Not run: this call's arguments were not valid JSON, so nothing was run. Send the call " +
  "again with its arguments as a JSON object.";

// A call's arguments, a JSON string or (from some local servers) an object,
// swapped and guarded; returned in the shape they came in.
export function swapToolValue(
  toolName: string,
  args: unknown,
  tags: Set<string>,
  callId?: string,
): { args: unknown; swapped: number } {
  if (typeof args === "string") {
    const result = swapToolJson(toolName, args, tags, callId);
    return { args: result.json, swapped: result.swapped };
  }
  if (args === undefined || args === null) return { args, swapped: 0 };
  const result = swapToolArguments(toolName, args, tags, callId);
  return { args: result.args, swapped: result.swapped };
}

export function swapToolJson(
  toolName: string,
  json: string,
  tags: Set<string>,
  callId?: string,
): { json: string; swapped: number; blocked?: boolean } {
  let args: unknown;
  try {
    args = json.trim() === "" ? {} : JSON.parse(json);
  } catch {
    // Agents repair broken JSON and run the call, which no guard has read.
    block(callId, UNREADABLE_CALL, tags);
    rememberBlockedInput(callId, json, tags);
    return { json: "{}", swapped: 0, blocked: true };
  }
  const result = swapToolArguments(toolName, args, tags, callId);
  if (result.blocked) return { json: "{}", swapped: 0, blocked: true };
  return result.swapped === 0
    ? { json, swapped: 0 }
    : { json: JSON.stringify(result.args), swapped: result.swapped };
}
