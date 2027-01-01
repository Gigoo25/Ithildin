// ithildin: the engine as a local HTTP proxy in front of model
// providers, for any agent that lets you set its base URL (Claude Code's
// ANTHROPIC_BASE_URL, Pi's per-provider baseUrl). It is the only redaction
// layer: agents run no redaction of their own, local models included.
//
//   http://127.0.0.1:<port>/<route>/<rest>  ->  <upstream><rest>
//
// Requests: every JSON body is redacted by the engine before it
// leaves (prompts, tool output, system prompts, compaction, subagents), and
// tool results that read a secret file are withheld whole (redact.ts). The
// user's own credentials pass through untouched; the proxy holds none.
// Responses: tool-call arguments get stand-ins swapped back to real values
// (see streams.ts), so tools run against real hosts and paths.
//
// It fails closed: an unknown route, an unreadable JSON body, a compressed
// request body, or a WebSocket upgrade is refused instead of forwarded raw.

import { AsyncLocalStorage } from "node:async_hooks";
import { readFileSync } from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import zlib from "node:zlib";
import {
  type Counts,
  type Format,
  blockedInput,
  blockedNotice,
  heldGrants,
  identityEntries,
  initEngine,
  maskedParts,
  redactHeaders,
  redactPath,
  redactQuery,
  redactRequest,
  refreshIdentity,
  saveDecisive,
  saveScanCache,
  shapingSwitch,
  type Stray,
  typedPromptCount,
} from "./redact.ts";
import { ScanPool, scanThreadCount, warmTexts } from "./scan-pool.ts";
import type { HiddenAt } from "./hidden.ts";
import { type Retrieval, shapeRequest, shapingOn, stripThinkingOn } from "./shape.ts";
import { configHome, NAME } from "../engine/lib/names.ts";
import { aliasStyle } from "../engine/lib/rules.ts";
import { type ActivityEvent, observeActivity } from "../engine/lib/activity.ts";
import { agentOf, childAgent } from "./agents.ts";
import { DASHBOARD_CSP, DASHBOARD_HTML, DASHBOARD_PATH } from "./dashboard.ts";
import { type Context, EventLog, kindOf, preview, shortSession } from "./events.ts";
import { type MaskedValue, SentRequests } from "./requests.ts";
import {
  firstPrompt,
  looksLikeNaming,
  renamedIn,
  replyText,
  type TitleAsk,
  titleAsk,
  titleFrom,
} from "./titles.ts";
import { AGENT, GUESS, SessionNames, USER } from "./sessions.ts";
import { createStatusBook } from "./status.ts";
import { noteParent } from "./subagent.ts";
import { PrefixWatch, threadOf } from "./prefix.ts";
import { allowAllWarning, coldWarning, Warmth } from "./warnings.ts";
import { answerMcp, offeredTool, Originals, outputId } from "./retrieve.ts";
import { isStandaloneSummary, markerText, unmarkedMessages } from "./mark.ts";
import { merge, type Usage, usageOf, usageOfEvent, usageText, writtenText } from "./usage.ts";
import { findWatched, knownValues, watchPolicy } from "./watch.ts";
import {
  Diagnoses,
  diagnosingOn,
  type Heard,
  heardIn,
  type MissSaver,
  type Thread,
} from "./diagnose.ts";
import { type Miss, pruneMisses, saveMiss } from "./misses.ts";
import { errorReply, readCapped, readCappedBytes } from "./reply.ts";
import { type SelfTest, selfTest } from "./selftest.ts";
import { createRewriter, formatSse, parseSseBlock, swapResponseBody } from "./streams.ts";
import { partsOfBody, partsOfEvent, type ReplyPart } from "./reply-parts.ts";
import { thinkingOfBody, thinkingOfEvent } from "./thinking.ts";
import { setOwnPort } from "./local-send.ts";
import type { Label } from "./trust.ts";
import { allowHint } from "./protect.ts";

export interface Route {
  upstream: string;
  // Path prefix rewrites, first match wins: {"/chat/": "/v1/chat/"}.
  rewrite?: Record<string, string>;
  // A proxy in front of the provider (Headroom, on 127.0.0.1:8787). The
  // request goes to this host with the endpoint suffix on the path and the
  // upstream in x-headroom-base-url, which is how Headroom learns where to
  // send it. Without it the request goes straight to `upstream`.
  via?: string;
  // Grants every request on this route holds, as if typed each prompt. Only
  // "pii" and "secret": a model on the user's own box sees what they see,
  // but its tool calls keep every action guard.
  allow?: RouteGrant[];
}

export const ROUTE_GRANTS = ["pii", "secret"] as const;
export type RouteGrant = (typeof ROUTE_GRANTS)[number];

// Upstreams for the subscriptions in use. A routes file adds to the table
// (local and LAN model servers, config/ithildin/routes.json) and can
// override an entry.
export const DEFAULT_ROUTES: Record<string, Route> = {
  anthropic: { upstream: "https://api.anthropic.com" },
  "openai-codex": { upstream: "https://chatgpt.com/backend-api" },
  // One Pi provider, three wire formats: Anthropic models append /v1/messages
  // to the base URL; OpenAI-compatible ones /chat/completions or /responses
  // to base + /v1.
  "opencode-go": {
    upstream: "https://opencode.ai/zen/go",
    rewrite: { "/chat/": "/v1/chat/", "/responses": "/v1/responses", "/models/": "/v1/models/" },
  },
};

// The proxy's own paths: a route by one of these names could never be reached.
const RESERVED_ROUTES = new Set(["health", "selftest", "mcp", "blocked", "dashboard"]);

export function loadRoutes(file: string | undefined): Record<string, Route> {
  if (!file) return DEFAULT_ROUTES;
  const fail = (why: string): never => {
    throw new Error(`ithildin: routes file ${file}: ${why}`);
  };
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(file, "utf8"));
  } catch (error) {
    fail((error as Error).message);
  }
  if (!isRecord(parsed)) return fail("expected an object of routes by name");
  const routes: Record<string, Route> = { ...DEFAULT_ROUTES };
  for (const [name, route] of Object.entries(parsed)) {
    if (RESERVED_ROUTES.has(name)) fail(`"${name}" is one of the proxy's own paths`);
    const over = typeof route === "string" ? { upstream: route } : route;
    if (!isRecord(over)) return fail(`route "${name}" is not an object`);
    // Field by field, not route by route: a file that says how to reach a
    // provider through a proxy should not have to repeat where its paths live,
    // and silently losing the rewrites turns every request into a refusal.
    const merged = { ...routes[name], ...over };
    const why = routeProblem(merged);
    if (why) fail(`route "${name}": ${why}`);
    routes[name] = merged as Route;
  }
  return routes;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isHttpUrl(value: unknown): boolean {
  return typeof value === "string" && /^https?:\/\/[^/]/.test(value) && URL.canParse(value);
}

// Checked at startup, so a bad file stops the proxy with its reason rather
// than failing every request that names the route.
function routeProblem(route: Record<string, unknown>): string | undefined {
  if (!isHttpUrl(route.upstream)) return "upstream must be an http(s) URL";
  if (route.via !== undefined && !isHttpUrl(route.via)) return "via must be an http(s) URL";
  const { allow } = route;
  if (
    allow !== undefined &&
    (!Array.isArray(allow) || allow.some((g) => !(ROUTE_GRANTS as readonly unknown[]).includes(g)))
  )
    return `allow must list only ${ROUTE_GRANTS.join(" and ")}`;
  const { rewrite } = route;
  if (rewrite === undefined) return undefined;
  if (!isRecord(rewrite) || Object.values(rewrite).some((to) => typeof to !== "string"))
    return "rewrite must map path prefixes to path prefixes";
  return undefined;
}

export function formatForPath(pathname: string): Format | undefined {
  if (/\/v1\/messages(?:\/count_tokens)?$/.test(pathname)) return "anthropic";
  if (pathname.endsWith("/chat/completions")) return "chat";
  if (pathname.endsWith("/responses")) return "responses";
  // Gemini's own API, as opencode Go's Gemini models are called.
  if (/\/models\/[^/]+:(?:generateContent|streamGenerateContent)$/.test(pathname)) return "gemini";
  return undefined;
}

// Shape fallback when the endpoint path is unrecognized (/v1/responses/compact,
// Ollama /api/chat), so request scanning still picks the right conversation key.
export function formatForBody(body: Record<string, unknown>): Format | undefined {
  if (Array.isArray(body.contents)) return "gemini";
  if (Array.isArray(body.input)) return "responses";
  if (Array.isArray(body.messages))
    return "system" in body && "max_tokens" in body ? "anthropic" : "chat";
  return undefined;
}

// The path a route's rewrites leave, which the upstream is appended to. First
// match wins.
function rewrittenTail(route: Route, rest: string): string {
  for (const [from, to] of Object.entries(route.rewrite ?? {})) {
    if (rest.startsWith(from)) return to + rest.slice(from.length);
  }
  return rest;
}

export function upstreamUrl(route: Route, rest: string, search: string): string {
  return route.upstream.replace(/\/+$/, "") + rewrittenTail(route, rest) + search;
}

// The endpoints a via host recognises at the end of a path. It appends a path
// of its own to whatever base it is given, so the proxy sends the suffix on and
// the upstream in a header. Longest first: /v1/messages/count_tokens must not
// be read as a /v1/messages request with a tail.
// Where a request goes, and what the headers say about it. Rewrites run first,
// so a via host is named the upstream the request would really have gone to. A
// path it would not recognise is refused rather than sent on: letting it
// through would leave the host to choose the upstream, which is the one thing
// the proxy has just decided.
function routeFor(
  route: Route,
  name: string,
  rest: string,
  search: string,
  headers: Headers,
  format?: Format,
): { target: string } | Response {
  const split = splitVia(route, rest, search, format);
  if (route.via && !split)
    return refuse(502, `route ${name} goes via ${route.via}, which cannot serve ${rest}`);
  if (split) {
    headers.set(BASE_URL_HEADER, split.base);
    if (split.original) headers.set(ORIGINAL_PATH_HEADER, split.original);
  }
  return { target: split?.url ?? upstreamUrl(route, rest, search) };
}

// How a via host is told where to send a request, and, when the path a rewrite
// left is not one it serves, which path the provider really wants.
const BASE_URL_HEADER = "x-headroom-base-url";
const ORIGINAL_PATH_HEADER = "x-headroom-original-path";

const VIA_SUFFIXES = [
  "/v1/messages/count_tokens",
  "/v1/messages",
  "/v1/chat/completions",
  "/chat/completions",
  "/v1/responses",
];

// The endpoint a via host serves for each wire format, for a path a rewrite
// has left unrecognisable. Gemini's own API is not one it serves.
const VIA_ENDPOINTS: Partial<Record<Format, string>> = {
  anthropic: "/v1/messages",
  chat: "/v1/chat/completions",
  responses: "/v1/responses",
};

// Where a request goes when its route names a via host: the endpoint suffix on
// the path, and the upstream to reach behind it. Undefined when the route has
// no via, or when the path ends in something a via host would not recognise and
// the format says nothing better — which is refused rather than guessed at,
// since sending it on would let the host pick the upstream itself.
//
// A rewrite can leave a path no via host serves: Copilot's /v1/responses is
// rewritten to /responses. Then the endpoint for the format is used and the
// real path rides along in x-headroom-original-path, which is what that header
// is for.
export function splitVia(
  route: Route,
  rest: string,
  search: string,
  format?: Format,
): { url: string; base: string; original?: string } | undefined {
  if (!route.via) return undefined;
  // The base and the path are known apart, which matters when the upstream has
  // a path of its own: everything a rewrite produced is the tail, and the whole
  // upstream is the base.
  const tail = rewrittenTail(route, rest);
  if (tail === "") return undefined;
  const base = route.upstream.replace(/\/+$/, "");
  const path = base + tail;
  const suffix = VIA_SUFFIXES.find((end) => path.endsWith(end));
  if (suffix)
    return {
      url: route.via.replace(/\/+$/, "") + suffix + search,
      base: path.slice(0, path.length - suffix.length),
    };
  const endpoint = format === undefined ? undefined : VIA_ENDPOINTS[format];
  if (!endpoint) return undefined;
  return {
    url: route.via.replace(/\/+$/, "") + endpoint + search,
    base,
    original: tail,
  };
}

// Pi's footer tags its requests with its session id (the proxy's own header,
// never forwarded); Claude sends X-Claude-Code-Session-Id itself. opencode
// sends x-opencode-session to its own providers, with x-opencode-client
// naming the agent (Pi sends it too, as "pi"), and x-session-affinity to the
// rest. Codex clients, Pi's openai-codex route among them, send session_id (or
// session-id) on the Responses API; the first header present wins.
const SESSION_HEADERS: [string, string][] = [
  ["x-ithildin-session", "pi"],
  ["x-claude-code-session-id", "claude"],
  ["x-opencode-session", "opencode"],
  ["x-session-affinity", "opencode"],
  ["session_id", "codex"],
  ["session-id", "codex"],
];
// Pi's subagents add whose they are to their own id: "<id>;parent=<id>". One
// header, since Pi refuses to send a request whose header names an unset
// variable, and a session with no parent has none to name.
const CHILD_SESSION = /^([\w-]{1,128});parent=([\w-]{1,128})$/;
const CLIENT_HEADER = "x-opencode-client";
// A client that sends the proxy's own session header may name itself with
// this one (mini-harness sends "mini"), so the dashboard calls its sessions
// "mini 1" rather than "pi 1". Never forwarded. A name that is not a short
// lowercase word is ignored: it would be shown on the dashboard as written.
const OWN_CLIENT_HEADER = "x-ithildin-client";
const CLIENT_NAME = /^[a-z][a-z0-9-]{0,23}$/;
// One trailing slash is forgiven: `/dashboard/` is the same page.
const OWN_PATH =
  /^\/(?:(selftest|health|mcp|blocked)|(dashboard)(?:\/(activity|requests|request|marks))?)\/?$/;
// Past any reply; a resumed chat sends its replies together.
const MARKS_CHARS_MAX = 8 * 1024 * 1024;
// Set by refuse() and removed by the handler, which logs the refusal for the
// dashboard. It never reaches the client.
const REFUSED_HEADER = "x-ithildin-refused";
// The dashboard answers only to a local name: a page on another site that
// points its own name at 127.0.0.1 (DNS rebinding) is turned away. Browsers
// resolve every *.localhost name to this machine themselves and never ask
// DNS (RFC 6761), so a page cannot be steered there by DNS rebinding.
const LOCAL_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]", "ithildin.localhost"]);
// The name the dashboard's address is printed with: it needs no setup.
export const DASHBOARD_HOST = "ithildin.localhost";

const HOP_HEADERS = [
  "host",
  "connection",
  "content-length",
  "accept-encoding",
  "transfer-encoding",
  "keep-alive",
  "upgrade",
  "te",
  "trailer",
  "proxy-connection",
  "proxy-authorization",
];

// Largest request body scanned. Anthropic's own limit is 32 MB; a bigger one
// would be refused upstream anyway, and holding it would cost that much memory
// per request here.
export const REQUEST_BYTES_MAX = 32 * 1024 * 1024;
// A JSON reply is read whole before it is parsed and checked.
export const REPLY_BYTES_MAX = 32 * 1024 * 1024;

// Deepest JSON nesting scanned. Provider requests nest about 20 deep (tool
// schemas included); redaction recurses, and 20,000 levels overflowed the
// stack. Refused up front, so no scan starts that cannot finish.
export const JSON_DEPTH_MAX = 256;

// Nesting depth of a parsed value, without recursion; stops past `limit`.
export function jsonDepth(value: unknown, limit: number): number {
  let deepest = 0;
  const stack: Array<[unknown, number]> = [[value, 1]];
  while (stack.length > 0) {
    const [item, depth] = stack.pop()!;
    if (!item || typeof item !== "object") continue;
    if (depth > deepest) deepest = depth;
    if (deepest > limit) return deepest;
    for (const child of Object.values(item)) stack.push([child, depth + 1]);
  }
  return deepest;
}

// Set while the self-test runs its probes: their requests, and the redirect it
// refuses on purpose, would read in the journal as real traffic. Its verdict
// is logged outside. Per async context, so a real request alongside still logs.
const selfTesting = new AsyncLocalStorage<true>();

function log(line: string): void {
  if (selfTesting.getStore()) return;
  process.stderr.write(`ithildin: ${line}\n`);
}

// Each tool no guard reads, named once, so the badge's ?Nt can be traced.
const UNGUARDED_MAX = 1000;
const unguardedSeen = new Set<string>();

function noteUnguarded(names: string[]): void {
  for (const name of names) {
    if (unguardedSeen.has(name) || unguardedSeen.size >= UNGUARDED_MAX) continue;
    unguardedSeen.add(name);
    log(`tool ${name} acts, and no guard reads its calls`);
  }
}

// Each stand-in found on disk, named once per file (redact.ts, strayStandIns).
const STRAYS_SEEN_MAX = 1000;
const straysSeen = new Set<string>();

function noteStrays(strays: Stray[] | undefined): void {
  for (const stray of strays ?? []) {
    const key = `${stray.standIn}\0${stray.file ?? stray.tool}`;
    if (straysSeen.has(key) || straysSeen.size >= STRAYS_SEEN_MAX) continue;
    straysSeen.add(key);
    const where = stray.file ? `${stray.file} (${stray.tool})` : `${stray.tool} output`;
    log(
      `stand-in ${JSON.stringify(stray.standIn)} is in ${where}: written to disk in its ` +
        `place; the model cannot see it, so fix it by hand`,
    );
  }
}

// Hidden text revealed in a request (hidden.ts), said once per place in a
// session: every later request carries the same turn.
const HIDDEN_SEEN_MAX = 1000;
const hiddenSeen = new Set<string>();

function noteHidden(found: HiddenAt[] | undefined, session: string | null): void {
  for (const { where, runs } of found ?? []) {
    const key = `${session ?? ""}\0${where}`;
    if (hiddenSeen.has(key) || hiddenSeen.size >= HIDDEN_SEEN_MAX) continue;
    hiddenSeen.add(key);
    log(
      `hidden text in ${where} (${runs} run${runs === 1 ? "" : "s"}): shown to the model ` +
        `marked as hidden, and the conversation is untrusted`,
    );
  }
}

function refuse(status: number, message: string): Response {
  log(`refused (${status}): ${message}`);
  return errorReply(status, message, { [REFUSED_HEADER]: message });
}

// What a reply tells the rest of the proxy as it passes: the fields the cache
// diagnosis reads (diagnose.ts), and the thinking, text and calls the dashboard
// shows as they are written, until the reply ends.
interface ReplyHooks {
  listen: (value: unknown) => void;
  think: (text: string) => void;
  say: (part: ReplyPart) => void;
  ended: () => void;
}
const NO_HOOKS: ReplyHooks = { listen: () => {}, think: () => {}, say: () => {}, ended: () => {} };

function rewriteSse(
  body: ReadableStream<Uint8Array>,
  format: Format,
  tags: Set<string>,
  done: (swapped: number, usage: Usage | undefined) => void,
  tap: (event: ActivityEvent) => unknown,
  hooks: ReplyHooks = NO_HOOKS,
): ReadableStream<Uint8Array> {
  const rewriter = createRewriter(format, tags);
  let usage: Usage | undefined;
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  let buffer = "";
  let finished = false;
  const finish = () => {
    if (finished) return;
    finished = true;
    done(rewriter.swapped, usage);
    hooks.ended();
  };
  const emit = (block: string, controller: TransformStreamDefaultController<Uint8Array>) => {
    const event = parseSseBlock(block);
    if (!event) {
      if (block.trim() !== "") controller.enqueue(encoder.encode(`${block}\n\n`));
      return;
    }
    const part = usageOfEvent(format, event.data);
    if (part) usage = merge(usage, part);
    if (
      event.data.includes('"diagnostics"') ||
      event.data.includes('"message_start"') ||
      event.data.includes('"input_transformations"')
    )
      hooks.listen(parsedOr(event.data));
    const thought = thinkingOfEvent(format, event.data);
    if (thought) hooks.think(thought);
    partsOfEvent(format, event.data).forEach(hooks.say);
    const outs = observeActivity(tap, () => rewriter.push(event));
    for (const out of outs) controller.enqueue(encoder.encode(formatSse(out)));
  };
  // `cancel` is in the Streams spec and Bun runs it, but TypeScript's lib does
  // not declare it on Transformer yet.
  const transformer: Transformer<Uint8Array, Uint8Array> & { cancel: () => void } = {
    transform(chunk, controller) {
      buffer += decoder.decode(chunk, { stream: true });
      const blocks = buffer.split(/\r?\n\r?\n/);
      buffer = blocks.pop() ?? "";
      for (const block of blocks) emit(block, controller);
    },
    flush(controller) {
      buffer += decoder.decode();
      if (buffer.trim() !== "") emit(buffer, controller);
      for (const out of observeActivity(tap, () => rewriter.flush()))
        controller.enqueue(encoder.encode(formatSse(out)));
      finish();
    },
    // A client may stop reading once it has the event it waits for (Pi's
    // Codex reader cancels on response.completed, before the upstream
    // closes), and then flush never runs: the usage already seen would go
    // unlogged and the reply never reach the cache diagnosis.
    cancel() {
      finish();
    },
  };
  return body.pipeThrough(new TransformStream(transformer));
}

// The scanners the handler calls; tests pass ones that fail, to show a
// failed scan refuses the request instead of forwarding it.
export type Redactors = {
  request: typeof redactRequest;
  query: typeof redactQuery;
  path: typeof redactPath;
  headers: typeof redactHeaders;
  // Scans a body's long strings on other threads before `request` runs
  // (scan-pool.ts). Optional: without it `request` scans everything itself.
  warm?: (body: Record<string, unknown>) => Promise<void>;
};
// Started by start(); tests that build a handler run without threads.
let scanPool: ScanPool | undefined;
// Set by start(), so only the running proxy writes misses to disk.
let missKeeper: MissSaver | undefined;

// Keeps a miss on disk and names it in the journal; a failure to write costs
// only the copy, never the request.
export function keepMiss(miss: Miss, save = saveMiss): void {
  try {
    const at = save(miss);
    if (at) log(`cache miss kept: ${at}`);
  } catch (error) {
    log(`cache miss not kept: ${(error as Error).message}`);
  }
}

// At start: kept misses past the limits go, so a lowered limit or a long
// stop does not wait for the next miss.
export function tidyMisses(prune = () => pruneMisses()): void {
  try {
    const dropped = prune();
    if (dropped > 0) log(`cache misses dropped: ${dropped}`);
  } catch (error) {
    log(`cache misses not tidied: ${(error as Error).message}`);
  }
}
const REDACTORS: Redactors = {
  request: redactRequest,
  query: redactQuery,
  path: redactPath,
  headers: redactHeaders,
  warm: async (body) => {
    if (scanPool !== undefined && scanPool.size > 0) await scanPool.warm(warmTexts(body));
  },
};

// What scanning a request body gave: the body to forward and what it found.
export type Scanned = {
  body: string | undefined;
  // The body as parsed JSON, for the watch list (watch.ts).
  object: unknown;
  // The body as the agent sent it, to tell redaction's prefix breaks from the
  // agent's (prefix.ts). Redaction builds a new body; this one is untouched.
  raw?: unknown;
  tags: Set<string>;
  hits: number;
  counts: Counts | undefined;
  prompts: number;
  scanMs: number;
  label: Label;
  unguarded: string[];
  // What the engine masked, for the dashboard (events.ts).
  activity: ActivityEvent[];
};

// The body as it goes upstream, which is the redacted one unless context
// shaping changed it, and what it did. `on` is shaping's answer for this
// session: undefined when there is no switch either way.
export type Forwarded = {
  body: string | undefined;
  // The shaped body before it was serialized, when shaping changed it.
  object?: Record<string, unknown>;
  on: boolean | undefined;
  masked: number;
  compacted: number;
  deduped: number;
  savedChars: number;
  savedCost: number;
  // Sent to a host whose client keeps all old tool output (opencode): the
  // unshaped request might not have fit, so savedCost is no estimate there.
  unpruned?: boolean;
  step?: { from: number; to: number };
};

// Hosts whose clients send every tool result they ever got. opencode does
// not prune, so its requests arrive larger than a context window and the
// saving shaping computes is against a request that could not be sent
// (CACHING.md).
const UNPRUNED_HOSTS = new Set(["opencode.ai"]);

function unscanned(): Scanned {
  return {
    body: undefined,
    object: undefined,
    tags: new Set(),
    hits: 0,
    counts: undefined,
    prompts: 0,
    scanMs: 0,
    label: { untrusted: false, private: false },
    unguarded: [],
    activity: [],
  };
}

type Decoder = (bytes: Buffer, options: { maxOutputLength: number }) => Promise<Buffer>;

// The encodings a request body is decoded from before it is scanned. Codex
// sends zstd to the ChatGPT backend; the redacted body goes on uncompressed.
const DECODERS: Record<string, Decoder> = {
  gzip: promisify(zlib.gunzip),
  "x-gzip": promisify(zlib.gunzip),
  deflate: promisify(zlib.inflate),
  br: promisify(zlib.brotliDecompress),
  zstd: promisify(zlib.zstdDecompress),
};

// The decoded body, capped like a plain one: a few kilobytes of zstd can
// expand to gigabytes, so the cap is on what comes out.
async function decodeBody(
  decode: Decoder,
  encoding: string,
  bytes: Buffer,
): Promise<Buffer | Response> {
  try {
    return await decode(bytes, { maxOutputLength: REQUEST_BYTES_MAX });
  } catch (error) {
    if ((error as { code?: string }).code === "ERR_BUFFER_TOO_LARGE")
      return refuse(413, `request body over ${REQUEST_BYTES_MAX} bytes once decoded`);
    return refuse(400, `request body is not valid ${encoding}`);
  }
}

// The request body redacted, or the refusal. Bodies not read as JSON pass
// only when empty.
async function scanRequest(
  request: Request,
  format: Format | undefined,
  redact: Redactors,
  session: string | null,
  granted?: readonly string[],
): Promise<Scanned | Response> {
  if (request.method === "GET" || request.method === "HEAD") return unscanned();
  const encoding = (request.headers.get("content-encoding") ?? "identity").trim().toLowerCase();
  const decode = DECODERS[encoding];
  if (encoding !== "identity" && !decode)
    return refuse(415, `compressed request bodies (${encoding}) cannot be scanned`);
  const declared = Number(request.headers.get("content-length") ?? 0);
  if (declared > REQUEST_BYTES_MAX)
    return refuse(413, `request body over ${REQUEST_BYTES_MAX} bytes`);
  const bytes = await readCappedBytes(request.body, REQUEST_BYTES_MAX);
  if (bytes === undefined) return refuse(413, `request body over ${REQUEST_BYTES_MAX} bytes`);
  const decoded = decode ? await decodeBody(decode, encoding, bytes) : bytes;
  if (decoded instanceof Response) return decoded;
  const raw = decoded.toString("utf8");
  const type = request.headers.get("content-type") ?? "";
  if (type.includes("json") || (format !== undefined && raw.trimStart().startsWith("{"))) {
    const parsed = parseRequestObject(raw);
    if (parsed instanceof Response) return parsed;
    await redact.warm?.(parsed);
    return redactBody(parsed, format ?? formatForBody(parsed) ?? "chat", redact, session, granted);
  }
  if (raw.length > 0)
    return refuse(415, `non-JSON request body (${type || "no content-type"}) cannot be scanned`);
  return unscanned();
}

function parseRequestObject(raw: string): Record<string, unknown> | Response {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return refuse(400, "request body is not valid JSON, refusing to forward it unscanned");
  }
  // Every provider API takes an object; anything else was forwarded
  // unscanned before.
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
    return refuse(400, "request body is not a JSON object, refusing to forward it unscanned");
  if (jsonDepth(parsed, JSON_DEPTH_MAX) > JSON_DEPTH_MAX)
    return refuse(400, `request body nests deeper than ${JSON_DEPTH_MAX} levels`);
  return parsed as Record<string, unknown>;
}

function redactBody(
  parsed: Record<string, unknown>,
  format: Format,
  redact: Redactors,
  session: string | null,
  granted?: readonly string[],
): Scanned | Response {
  try {
    const started = performance.now();
    const activity: ActivityEvent[] = [];
    const redacted = observeActivity(
      (event) => activity.push(event),
      () => redact.request(format, parsed, session, granted),
    );
    saveDecisive();
    const scanMs = Math.round(performance.now() - started);
    noteUnguarded(redacted.unguarded);
    noteStrays(redacted.strays);
    noteHidden(redacted.hidden, session);
    // Single-message side requests (titles, quota probes) are not the
    // conversation, so they do not set its badge.
    const turns = Array.isArray(parsed.messages)
      ? parsed.messages
      : format === "gemini"
        ? parsed.contents
        : parsed.input;
    const conversation = Array.isArray(turns) && turns.length > 1;
    return {
      body: JSON.stringify(redacted.body),
      object: redacted.body,
      raw: parsed,
      tags: redacted.tags,
      hits: redacted.hits,
      counts: conversation ? redacted.counts : undefined,
      prompts: conversation ? typedPromptCount(format, parsed) : 0,
      scanMs,
      label: redacted.label,
      unguarded: redacted.unguarded,
      activity,
    };
  } catch (error) {
    return refuse(
      500,
      `redaction failed (${(error as Error).name}), refusing to forward unscanned`,
    );
  }
}

// The path and query string redacted and the headers redacted in place,
// their hits added to the body's; or the refusal.
function redactUrl(
  rest: string,
  search: string,
  headers: Headers,
  scanned: Scanned,
  redact: Redactors,
): { rest: string; search: string } | Response {
  try {
    const { path, query, sent } = observeActivity(
      (event) => scanned.activity.push(event),
      () => ({
        path: redact.path(rest, scanned.tags),
        query: redact.query(search, scanned.tags),
        sent: redact.headers(headers, scanned.tags),
      }),
    );
    scanned.hits += path.hits + query.hits + sent.hits;
    if (scanned.counts) scanned.counts.masked += path.values + query.values + sent.values;
    return { rest: path.path, search: query.search };
  } catch (error) {
    return refuse(
      500,
      `URL or header redaction failed (${(error as Error).name}), refusing to forward unscanned`,
    );
  }
}

async function runSelfTest(routes: Record<string, Route>, redact: Redactors): Promise<SelfTest> {
  const proof = await selfTesting.run(true, () =>
    selfTest((upstream) => createHandler(routes, upstream, redact)),
  );
  log(
    proof.ok
      ? `self-test passed (${proof.ms}ms)`
      : `self-test FAILED: ${proof.failures.join("; ")}`,
  );
  return proof;
}

function refuseUnproven(proof: SelfTest | undefined): Response {
  const message = proof
    ? `self-test failed (${proof.failures.join("; ")}), refusing to forward`
    : "self-test has not run yet";
  return refuse(503, message);
}

// Why a gated handler is not serving, for the badge; undefined while it is.
function downBadge(proof: SelfTest | undefined, gated: boolean): string | undefined {
  if (proof && !proof.ok) {
    const [first, ...rest] = proof.failures;
    return `ITHILDIN DOWN · self-test: ${first}${rest.length > 0 ? ` (+${rest.length})` : ""}`;
  }
  return gated && !proof ? "ITHILDIN DOWN · self-test pending" : undefined;
}

function health(
  url: URL,
  routes: Record<string, Route>,
  book: ReturnType<typeof createStatusBook>,
  proof: SelfTest | undefined,
  gated: boolean,
): Response {
  // Not serving reads as down: both badges turn red on a non-200, and show
  // the badge text it carries.
  const down = downBadge(proof, gated);
  if (down) return Response.json({ ok: false, badge: down, selftest: proof }, { status: 503 });
  const status = book.lookup(
    url.searchParams.get("session") ?? undefined,
    url.searchParams.get("route") ?? undefined,
  );
  const limits = book.limits(url.searchParams.get("route") ?? status?.route);
  return Response.json({
    ok: true,
    routes: Object.keys(routes),
    badge: status?.badge ?? "ITHILDIN ON",
    status,
    ...(limits ? { limits } : {}),
    selftest: proof,
  });
}

// `gated`: refuse model requests until a self-test passes (selftest.ts). The
// server's handler is gated; the self-test's own and the tests' are not.
// What the proxy keeps between requests, and the turn counter it numbers them
// with. One object, so the request path can be handed over whole.
interface Stores {
  book: ReturnType<typeof createStatusBook>;
  events: EventLog;
  kept: SentRequests;
  names: SessionNames;
  prefixes: PrefixWatch;
  originals: Originals;
  diagnoses: Diagnoses;
  warmth: Warmth;
  turns: number;
}

// A request for a provider: scan it, mask it, send it, and check the reply on
// the way back. Everything the proxy knows about one request happens here, and
// nothing above it decides anything but which of the proxy's own endpoints the
// path names.
async function forward(
  stores: Stores,
  deps: { routes: Record<string, Route>; fetchUpstream: typeof fetch; redact: Redactors },
  request: Request,
  url: URL,
  name: string,
  route: Route,
  rest: string,
  format: Format | undefined,
): Promise<Response> {
  const { book, events, kept, names } = stores;
  const { fetchUpstream, redact } = deps;
  const session = sessionOf(request);
  if (session?.parent) noteParent(session.id, session.parent);
  const headers = forwardedHeaders(request);

  const scanned = await scanRequest(request, format, redact, session?.id ?? null, route.allow);
  if (scanned instanceof Response) return scanned;
  const { tags } = scanned;
  // Context shaping runs after redaction and after the request is recorded, so
  // the conversation the dashboard keeps is the one that arrived and only the
  // forwarded copy is shaped. It is pure and fails open: a request it cannot
  // shape goes upstream exactly as redaction left it.
  const shaped = forwardedCopy(stores, scanned, format, session?.id ?? null, name, route);
  const sent = redactUrl(rest, url.search, headers, scanned, redact);
  if (sent instanceof Response) return sent;
  const routed = routeFor(route, name, sent.rest, sent.search, headers, format);
  if (routed instanceof Response) return routed;
  const context = requestContext(stores, name, sent.rest, session, { format, scanned });
  const id = recordScan({ book, events, kept }, context, scanned, shaped.on, shaped);
  const stopped = watchOutgoing(events, context, scanned, sent);
  if (stopped) return (kept.ended(id), stopped);
  const broke = noteBreak(stores, context, format, scanned, shaped);
  const renamed = nameSession(names, session, scanned, context.agent !== undefined);
  const ask = session ? titleAsk(scanned.object) : undefined;

  const main = isMainRequest(scanned.object);
  const thread =
    session && main && format
      ? threadOf(format, session.id, (shaped.object ?? scanned.object) as Record<string, unknown>)
      : undefined;
  const asking = { stores, thread, main, format };
  const reached = await sendAsking(asking, fetchUpstream, routed.target, request, headers, shaped);
  // The refusal's own line names no request; this one says whose it was.
  if ("refused" in reached) {
    const trail = cacheTrail(format, context.sender, false, shaped.object ?? scanned.object);
    log(scannedLine(name, sent.rest, reached.refused.status, scanned, shaped) + trail);
    kept.ended(id);
    return reached.refused;
  }
  const { upstream } = reached;
  book.noteLimits(name, upstream.headers);
  if (session && ask && upstream.ok) noteTitle(upstream.clone(), ask, session.id, names, renamed);

  const line =
    scannedLine(name, sent.rest, upstream.status, scanned, shaped) +
    cacheTrail(format, context.sender, asking.main, shaped.object ?? scanned.object) +
    broke;
  const tap = (event: ActivityEvent) => events.record(context, event);
  const asked = request.method !== "GET" && request.method !== "HEAD";
  const heard: Heard = {};
  const counted = usageCounter(stores, context, { main: asking.main, scanned, shaped });
  const diagnosed = missDiagnosis(asking, reached.asked, heard, scanned, shaped);
  const answered = (usage: Usage | undefined) => counted(usage) + diagnosed(usage);
  const hooks = replyHooks(kept, id, heard, request.signal);
  const reply = await relayReply(upstream, { format, asked }, tags, line, tap, answered, hooks);
  // A rewritten stream ends when it does (rewriteSse); any other reply is over.
  if (!reply.headers.get("content-type")?.includes("text/event-stream")) hooks.ended();
  return reply;
}

// The hooks for one request's reply: what it says for the cache diagnosis goes
// in `heard`, and what it says to the request the dashboard keeps. An agent
// that hangs up ends the reply too, since the stream never finishes.
function replyHooks(
  kept: SentRequests,
  id: number | undefined,
  heard: Heard,
  signal: AbortSignal,
): ReplyHooks {
  const listen = (value: unknown) => Object.assign(heard, heardIn(value));
  if (id === undefined) return { ...NO_HOOKS, listen };
  const ended = () => kept.ended(id);
  signal.addEventListener("abort", ended, { once: true });
  return {
    listen,
    think: (text) => kept.think(id, text),
    say: (part) => kept.say(id, part),
    ended,
  };
}

// How long an upstream has to start its reply. A long non-streamed answer
// can take minutes before its headers, so this is generous; it is there for
// an upstream that took the connection and then went silent, which would
// otherwise hold the agent until its own timeout.
export const UPSTREAM_HEADERS_MS = 10 * 60 * 1000;

// The upstream's reply, or the proxy's refusal when it cannot be reached or
// does not start answering in time. The deadline ends at the headers: a
// stream that has started runs as long as the agent keeps listening.
export async function fetchHeaders(
  fetchUpstream: typeof fetch,
  target: string,
  request: Request,
  init: RequestInit,
  deadlineMs = UPSTREAM_HEADERS_MS,
): Promise<{ upstream: Response } | { refused: Response }> {
  const late = new AbortController();
  const timer = setTimeout(() => late.abort(), deadlineMs);
  const signal = AbortSignal.any([request.signal, late.signal]);
  const send = () => fetchUpstream(target, { ...init, signal });
  try {
    try {
      return { upstream: await send() };
    } catch (error) {
      // A pooled connection the upstream closed while idle fails the next
      // request on it: 213 of 214 such refusals in two days were Claude Code's
      // body-less /api/hello. One without a body is safe to send again; one
      // with a body may have reached the model, so it is not.
      const closed = /connection was closed/i.test((error as Error).message);
      if (signal.aborted || init.body != null || !closed) throw error;
      return { upstream: await send() };
    }
  } catch (error) {
    if (late.signal.aborted)
      return { refused: refuse(504, `upstream sent no reply within ${deadlineMs / 1000}s`) };
    return { refused: refuse(502, `upstream unreachable (${(error as Error).message})`) };
  } finally {
    clearTimeout(timer);
  }
}

// A stream event's data as JSON, or undefined when it is not.
function parsedOr(data: string): unknown {
  try {
    return JSON.parse(data);
  } catch {
    return undefined;
  }
}

// What the log says about a reply's cache read. Anthropic says why a request it
// was asked about missed; for the rest the usage is all there is
// (diagnose.ts). A Responses request that names its previous response carries
// only the new items, so there is nothing to compare. A Responses step reads
// back only the prompt's start, so it is not measured as a short read.
function missDiagnosis(
  sent: { stores: Stores; thread: Thread | undefined; format: Format | undefined },
  asked: boolean,
  heard: Heard,
  scanned: Scanned,
  shaped: Forwarded,
): (usage: Usage | undefined) => string {
  const { stores, thread, format } = sent;
  const carried = (scanned.object as { previous_response_id?: unknown } | undefined)
    ?.previous_response_id;
  const measured = thread && !(format === "responses" && carried);
  return (usage) =>
    asked
      ? stores.diagnoses.answer(thread!, !!shaped.step, heard, shaped.body)
      : measured
        ? stores.diagnoses.measure(
            thread,
            !!shaped.step,
            usage,
            shaped.body,
            format === "responses",
          )
        : "";
}

// Sends a request upstream, asking Anthropic why a main Claude request missed
// the cache (diagnose.ts) when it is one; when Anthropic refuses the question,
// the proxy stops asking and sends the request again as it was.
async function sendAsking(
  asking: {
    stores: Stores;
    thread: Thread | undefined;
    main: boolean;
    format: Format | undefined;
  },
  fetchUpstream: typeof fetch,
  target: string,
  request: Request,
  headers: Headers,
  shaped: Forwarded,
): Promise<({ upstream: Response } | { refused: Response }) & { asked: boolean }> {
  const { diagnoses } = asking.stores;
  const plain = () =>
    fetchHeaders(fetchUpstream, target, request, {
      method: request.method,
      headers,
      body: shaped.body,
      redirect: "manual",
    });
  const firstParty = new URL(target).hostname === "api.anthropic.com";
  const eligible = asking.format === "anthropic" && asking.thread && asking.main && firstParty;
  const askHeaders = new Headers(headers);
  const body =
    eligible && shaped.body !== undefined && diagnosingOn()
      ? diagnoses.ask(asking.thread!, !!shaped.step, shaped.body, askHeaders)
      : undefined;
  if (body === undefined) return { ...(await plain()), asked: false };
  const init = { method: request.method, headers: askHeaders, body, redirect: "manual" as const };
  const reached = await fetchHeaders(fetchUpstream, target, request, init);
  if ("refused" in reached) return { ...reached, asked: true };
  const text = reached.upstream.status === 400 ? await reached.upstream.clone().text() : "";
  if (!diagnoses.refused(reached.upstream.status, text)) return { ...reached, asked: true };
  log(`cache diagnostics refused upstream, no longer asked: ${text.slice(0, 200)}`);
  await reached.upstream.body?.cancel();
  return { ...(await plain()), asked: false };
}

// What a reply says it cost, counted for the dashboard and named in the
// journal line it ends; a main request's reply also tells whether a pause
// let the cache lapse (warnings.ts), on a line of its own, as does a typed
// one-time [allow-all], once per prompt.
function usageCounter(
  stores: Stores,
  context: Context,
  request: { main: boolean; scanned: Scanned; shaped: Forwarded },
): (usage: Usage | undefined) => string {
  const { session } = context;
  const { scanned } = request;
  const once = allowAllWarning(scanned.tags, heldGrants(session));
  if (once && session && stores.warmth.firstOf(session, scanned.prompts))
    log(once + cacheTrail(undefined, session, false, undefined));
  const sent = request.shaped.object ?? scanned.object ?? {};
  const cache = { main: request.main, markers: markerText(sent as Record<string, unknown>) };
  const idle = session && cache.main ? stores.warmth.idle(session) : undefined;
  return (usage) => {
    if (!usage) return "";
    stores.events.usage(usage, context);
    if (session && cache.main) {
      stores.warmth.heard(session, cache.markers);
      const cold = coldWarning(idle, usage);
      if (cold) log(`${cold}${cacheTrail(undefined, session, false, undefined)}`);
    }
    return ` usage=${usageText(usage)}${writtenText(usage)}`;
  };
}

// Which session and model a request belongs to, and for a main Anthropic
// request where its cache markers sit, so a step can be read against the
// requests before it in its own session from the journal alone: sessions
// interleave there, and the cache entries a step could read are the ones the
// session's earlier requests left. `sent` is the body as it went upstream.
export function cacheTrail(
  format: Format | undefined,
  session: string | undefined,
  main: boolean,
  sent: unknown,
): string {
  const body = sent && typeof sent === "object" ? (sent as Record<string, unknown>) : undefined;
  const at = session ? ` session=${shortSession(session)}` : "";
  const model =
    typeof body?.model === "string" && body.model ? ` model=${body.model.replace(/\s/g, "_")}` : "";
  if (format !== "anthropic" || !main || !body) return at + model;
  return `${at}${model} markers=${markerText(body) || "none"}`;
}

// Whether this request broke its conversation's cached prefix, and where:
// counted for the dashboard, and the journal's words for it. Only a main
// request is compared, since a side request has a conversation of its own.
function noteBreak(
  stores: Stores,
  context: Context,
  format: Format | undefined,
  scanned: Scanned,
  shaped: Forwarded,
): string {
  const arrived = scanned.object as Record<string, unknown> | undefined;
  if (!format || !context.sender || !isMainRequest(arrived)) return "";
  const raw = (scanned.raw ?? arrived) as Record<string, unknown>;
  const sent = shaped.object ?? arrived!;
  const found = stores.prefixes.check(format, context.sender, { raw, arrived: arrived!, sent });
  if (!found) return "";
  stores.events.cacheBreak(context, found);
  return ` cachebreak=${found.at.replace(" ", "")}(${found.cause})`;
}

// Whose request this is, for the journal and the dashboard.
function requestContext(
  stores: Stores,
  route: string,
  endpoint: string,
  session: Session | undefined,
  { format, scanned }: { format: Format | undefined; scanned: Scanned },
): Context {
  const agent = session?.parent
    ? childAgent(session.id, scanned.object)
    : session && agentOf(format, scanned.object);
  // Only what is shown goes by the parent. Its allow tags are not the child's.
  const shown = session?.parent ?? session?.id;
  // Shown on the dashboard, so held to what a session's title is (nameSession).
  if (agent && watchHits(scanned, agent.name)) agent.name = "Subagent";
  if (agent?.brief && watchHits(scanned, agent.brief)) delete agent.brief;
  return {
    route,
    endpoint,
    session: shown,
    sender: session?.id,
    ...(session && shown ? { sessionName: stores.names.name(session.client, shown) } : {}),
    ...(agent ? { agent } : {}),
    turn: ++stores.turns,
  };
}

// The copy to forward: shaped, flagged for hosts whose clients keep every
// tool output, and a one-shot summary without its message markers.
function forwardedCopy(
  stores: Stores,
  scanned: Scanned,
  format: Format | undefined,
  session: string | null,
  name: string,
  route: Route,
): Forwarded {
  const shaped = shapeOutgoing(scanned, format ?? "chat", session, stores.originals, name);
  if (UNPRUNED_HOSTS.has(new URL(route.upstream).hostname)) shaped.unpruned = true;
  if (format === "anthropic") unmarkSummary(scanned, shaped);
  return shaped;
}

// A one-shot summary is forwarded without message markers (isStandaloneSummary).
export function unmarkSummary(scanned: Scanned, shaped: Forwarded): void {
  const object = (shaped.object ?? scanned.object) as Record<string, unknown> | undefined;
  if (!object || typeof object !== "object" || !isStandaloneSummary(object)) return;
  const unmarked = unmarkedMessages(object);
  if (!unmarked) return;
  shaped.object = unmarked;
  shaped.body = JSON.stringify(unmarked);
}

// The body to forward and whether shaping was on for it. `on` is undefined
// when the client named no session and the switch could not be read, which is
// what leaves the badge unmentioned rather than claiming a layer is off.
export function shapeOutgoing(
  scanned: Scanned,
  format: Format,
  session: string | null,
  originals?: Originals,
  route?: string,
): Forwarded {
  const object = scanned.object as Record<string, unknown>;
  const off: Forwarded = {
    body: scanned.body,
    on: undefined,
    masked: 0,
    compacted: 0,
    deduped: 0,
    savedChars: 0,
    savedCost: 0,
  };
  // A request with no body (a GET, Claude Code's /api/hello) has nothing to
  // shape, and is no shaping failure.
  if (!object || typeof object !== "object") return off;
  try {
    // Reading the session's switch walks the body, so it belongs inside the
    // guard with the shaping itself: a body that throws leaves shaping
    // unanswered, which the badge reads as "no answer", not as "off".
    const state = shapingSwitch(format, object, session);
    // Off for the whole proxy is off for every session, whatever its own switch
    // says, and the badge says so.
    if (!shapingOn()) return { ...off, on: false };
    if (state.on === false) return { ...off, on: false };
    const result = shapeRequest(
      format,
      object,
      retrievalFor(object, originals),
      stripThinkingOn(),
      route,
    );
    if (!result) return { ...off, on: state.on };
    return {
      body: JSON.stringify(result.body),
      object: result.body,
      on: state.on,
      masked: result.masked,
      compacted: result.compacted,
      deduped: result.deduped,
      savedChars: result.savedChars,
      savedCost: result.savedCost,
      ...(result.step ? { step: result.step } : {}),
    };
  } catch (error) {
    // Shaping is an optimization. A request it cannot handle is forwarded as
    // redaction left it, never refused: refusing here would fail a turn over
    // saved tokens. But said, since a session that never shapes otherwise
    // looks the same in the journal as one too short to.
    noteShapingFailed(error, session);
    return off;
  }
}

// A shaping failure, said once per session: every later request of it
// carries the same history and would fail the same way.
const SHAPING_FAILED_MAX = 1000;
const shapingFailed = new Set<string>();

function noteShapingFailed(error: unknown, session: string | null): void {
  const key = session ?? "";
  if (shapingFailed.has(key) || shapingFailed.size >= SHAPING_FAILED_MAX) return;
  shapingFailed.add(key);
  const message = error instanceof Error ? error.message : String(error);
  log(`shaping failed${session ? ` for session ${session}` : ""}: ${message}; sent unshaped`);
}

export function createHandler(
  routes: Record<string, Route>,
  fetchUpstream: typeof fetch = fetch,
  redact: Redactors = REDACTORS,
  gated = false,
) {
  // What redaction did per conversation, for the status badges (status.ts):
  // only this machine learns that swapping happens.
  const stores: Stores = {
    book: createStatusBook(),
    events: new EventLog(),
    kept: new SentRequests(),
    names: new SessionNames(),
    prefixes: new PrefixWatch(),
    originals: new Originals(),
    diagnoses: new Diagnoses((miss) => missKeeper?.(miss)),
    warmth: new Warmth(),
    turns: 0,
  };
  const { book, events, kept, names } = stores;
  let proof: SelfTest | undefined;
  // One run at a time: callers that arrive during a run share its result, so
  // a burst of requests neither stacks probes nor races to set `proof`.
  let proving: Promise<SelfTest> | undefined;
  const prove = (): Promise<SelfTest> =>
    (proving ??= runSelfTest(routes, redact)
      .then((result) => (proof = result))
      .finally(() => (proving = undefined)));
  const respond = async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const found = OWN_PATH.exec(url.pathname);
    const own = found?.[1] ?? (found?.[2] ? (found[3] ?? "dashboard") : undefined);
    const turnedAway = own ? ownRefusal(own, request, url) : undefined;
    if (turnedAway) return turnedAway;
    if (own === "selftest") {
      const result = await prove();
      return Response.json(result, { status: result.ok ? 200 : 503 });
    }
    if (own === "health") return health(url, routes, book, proof, gated);
    if (own === "mcp") return answerMcp(request, stores.originals);
    if (own === "blocked") return blockedReply(url);
    if (own === "marks") return marks(request, kept);
    if (own === "dashboard" || own === "activity" || own === "requests" || own === "request")
      return dashboard(own, url, { events, kept, names });
    const page = pageRefusal(request, url);
    if (page) return page;
    if (gated && !proof?.ok) return refuseUnproven(proof);
    const match = /^\/([^/]+)(\/.*)?$/.exec(url.pathname);
    const route = match ? routes[match[1]!] : undefined;
    if (!match || !route) return refuse(404, `no route for ${url.pathname.split("/")[1] ?? ""}`);
    // A socket's frames cannot be scanned one request at a time.
    if (request.headers.get("upgrade")) return refuse(501, "WebSocket upgrades cannot be scanned");
    const rest = match[2] ?? "";
    const deps = { routes, fetchUpstream, redact };
    return forward(stores, deps, request, url, match[1]!, route, rest, formatForPath(rest));
  };
  return async (request: Request): Promise<Response> => {
    let response: Response;
    try {
      response = await respond(request);
    } catch (error) {
      // A bug, not a refusal by design; still the proxy's JSON, and still on
      // the dashboard, rather than the runtime's bare 500.
      response = refuse(500, `internal error (${(error as Error).message})`);
    }
    return logRefusal(events, response);
  };
}

// Why a call was withheld, for the harness that got it. A blocked call reaches
// the harness with empty arguments, which it reports as its own validation
// error ("command: missing"); the notice itself only replaces the result on
// the way back to the model, so the person at the terminal never saw it. The
// notice is the text the model is sent, so it holds nothing masked.
function blockedReply(url: URL): Response {
  const notice = blockedNotice(url.searchParams.get("call") ?? "");
  return notice === undefined
    ? errorReply(404, "no blocked call under that id")
    : Response.json({ notice, input: blockedInput(url.searchParams.get("call") ?? "") });
}

// The proxy's own endpoints answer only this machine, and only the methods
// they serve. A local name alone does not stop a page in the browser: it can
// load http://127.0.0.1:<port>/selftest as an image. The browser says where a
// request came from in sec-fetch-site; curl and the agents send none.
function ownRefusal(own: string, request: Request, url: URL): Response | undefined {
  const site = request.headers.get("sec-fetch-site");
  const origin = request.headers.get("origin");
  // Following a link to the page is fine; it is what the page then fetches
  // that must come from the page itself.
  const opened = own === "dashboard" && request.headers.get("sec-fetch-mode") === "navigate";
  const foreignSite = site !== null && site !== "same-origin" && site !== "none" && !opened;
  const foreignOrigin = origin !== null && origin !== url.origin && !opened;
  if (!LOCAL_HOSTS.has(url.hostname) || foreignSite || foreignOrigin)
    return errorReply(403, "forbidden");
  const allowed = own === "mcp" || own === "marks" ? ["POST"] : ["GET", "HEAD"];
  if (allowed.includes(request.method)) return undefined;
  return errorReply(405, `${request.method} not allowed`, { allow: allowed.join(", ") });
}

// A web page must not reach a model route: the reply holds the real value of
// every stand-in the page thought to name. A host that is not this machine's is
// a page whose own name was pointed here (DNS rebinding); an origin is a page on
// another site. A local page (a chat UI on another port) and an editor's own
// scheme may; agents send no origin.
function pageRefusal(request: Request, url: URL): Response | undefined {
  const origin = request.headers.get("origin");
  if (LOCAL_HOSTS.has(url.hostname) && (origin === null || localOrigin(origin))) return undefined;
  return refuse(403, "model routes answer only programs and pages of this machine");
}

// "null" is a sandboxed frame or a file, which any site can make.
function localOrigin(origin: string): boolean {
  if (!URL.canParse(origin)) return false;
  const { protocol, hostname } = new URL(origin);
  return !/^https?:$/.test(protocol) || LOCAL_HOSTS.has(hostname);
}

// One line in the journal: what was asked, what came back, what it cost, and
// what was changed. scan= is the redaction time this proxy adds to each
// request; allow= names the tags the user's latest prompt carried ([allow-pii]
// → pii), so the journal shows when masking or a guard was lifted. redacted=
// counts distinct values, not spans: one value masked in a hundred places is
// redacted=1, since what matters is how many things were held back.
export function journalLine(
  route: string,
  rest: string,
  status: number,
  scanMs: number,
  tags: ReadonlySet<string>,
  hits: number,
  shaped?: Forwarded,
  withheld = 0,
): string {
  const allowed = tags.size > 0 ? ` allow=${[...tags].sort().join(",")}` : "";
  // Characters sent as an "[ithildin: omitted …]" marker: a scan that ran out
  // of time, or a string over the scan limit. Named only when there were some.
  const held = withheld > 0 ? ` withheld=${withheld}` : "";
  // Shaping is named only when it changed the body, so the journal reads the
  // same as before on a request nothing was shaped on.
  const repeats = shaped?.deduped ? `${shaped.deduped}d` : "";
  const work =
    shaped && (shaped.masked > 0 || shaped.compacted > 0 || shaped.deduped > 0)
      ? ` shaped=${shaped.masked}m${shaped.compacted}c${repeats} saved=${shaped.savedChars}`
      : "";
  // A step moves the cutoff, in turns; named from the body, so the journal
  // knows a step after a restart, when the proxy has no request to compare.
  const step = shaped?.step ? ` step=${shaped.step.from}>${shaped.step.to}` : "";
  const scan = `scan=${scanMs}ms${allowed} redacted=${hits}${held}`;
  return `${route}${rest} ${status} ${scan}${work}${step}`;
}

// The oldest Bun the engine's per-rule scan deadlines work on. Before this they
// do not fire in time: a scan that should take a second takes minutes, with no
// error anywhere, which reads as a hung proxy rather than an old runtime.
export const MIN_BUN = "1.4.2";

// Whether `version` is older than `min`, compared part by part so 1.10 is newer
// than 1.4 and 1.4.10 is newer than 1.4.2.
export function bunTooOld(version: string, min = MIN_BUN): boolean {
  const parts = (text: string) => text.split(".").map((part) => Number(part) || 0);
  const at = parts(version);
  const want = parts(min);
  for (let part = 0; part < Math.max(at.length, want.length); part++) {
    const got = at[part] ?? 0;
    const need = want[part] ?? 0;
    if (got !== need) return got < need;
  }
  return false;
}

interface Session {
  id: string;
  client: string;
  // The session whose subagent this one is.
  parent?: string;
}

// The session id, and the agent that sent it, by the header it used.
function sessionOf(request: Request): Session | undefined {
  for (const [header, client] of SESSION_HEADERS) {
    const id = request.headers.get(header);
    if (!id) continue;
    if (header === SESSION_HEADERS[0]![0]) {
      const own = request.headers.get(OWN_CLIENT_HEADER) ?? "";
      const named = CLIENT_NAME.test(own) ? own : client;
      const child = CHILD_SESSION.exec(id);
      return child ? { id: child[1]!, client: named, parent: child[2]! } : { id, client: named };
    }
    const named = header === "x-opencode-session" ? request.headers.get(CLIENT_HEADER) : null;
    return { id, client: named === "pi" ? "pi" : client };
  }
  return undefined;
}

// The request's headers as the upstream gets them.
function forwardedHeaders(request: Request): Headers {
  const headers = new Headers(request.headers);
  for (const name of HOP_HEADERS) headers.delete(name);
  // A compressed body was decoded to be scanned, and goes on as plain JSON.
  headers.delete("content-encoding");
  headers.delete(SESSION_HEADERS[0]![0]);
  headers.delete(OWN_CLIENT_HEADER);
  // The proxy names the upstream, never the agent: a client's own routing
  // header is dropped whether or not this route goes through a via host.
  for (const name of [...headers.keys()]) {
    if (name.toLowerCase().startsWith("x-headroom-")) headers.delete(name);
  }
  headers.set("accept-encoding", "identity");
  return headers;
}

// A refusal for the dashboard; its marker header stays inside the proxy.
function logRefusal(events: EventLog, response: Response): Response {
  const refusal = response.headers.get(REFUSED_HEADER);
  if (refusal === null) return response;
  response.headers.delete(REFUSED_HEADER);
  events.refused(response.status, refusal);
  return response;
}

// A naming request's reply, read beside the client's copy: the session's
// title, with stand-ins, as the provider sent it (titles.ts). The user's own
// name stands: a later model title does not replace it.
function noteTitle(
  // Only the body is wanted, and asking for that rather than for a Response
  // keeps clear of the two Response types the runtime declares: `fetch` gives
  // back one, and the global constructor is the other.
  reply: { text(): Promise<string> },
  ask: TitleAsk,
  id: string,
  names: SessionNames,
  renamed: string | undefined,
): void {
  reply
    .text()
    .then((raw) => {
      const title = titleFrom(ask, replyText(raw));
      if (!title) return;
      names.title(id, title, renamed ? USER : ask === "name" ? USER : AGENT);
      log(`session naming: ${id.slice(0, 8)} is now "${title}"`);
    })
    .catch(() => undefined);
}

// The dashboard page, or what it polls: the events after `?since=` with the
// sessions' names, the list of requests kept, or one request's text.
function dashboard(
  own: "dashboard" | "activity" | "requests" | "request",
  url: URL,
  { events, kept, names }: { events: EventLog; kept: SentRequests; names: SessionNames },
): Response {
  const headers = { "cache-control": "no-store" };
  if (own === "dashboard") {
    const page = {
      ...headers,
      "content-type": "text/html",
      "content-security-policy": DASHBOARD_CSP,
    };
    return new Response(DASHBOARD_HTML, { headers: page });
  }
  if (own === "requests") return Response.json(kept.list(), { headers });
  if (own === "request" && url.searchParams.has("reply")) {
    const reply = kept.reply(Number(url.searchParams.get("id")));
    if (reply === undefined) return errorReply(404, "no such request");
    return Response.json(reply, { headers });
  }
  if (own === "request" && url.searchParams.has("earlier")) {
    const earlier = kept.earlier(Number(url.searchParams.get("id")));
    if (earlier === undefined) return errorReply(404, "no such request");
    return Response.json(earlier, { headers });
  }
  if (own === "request" && url.searchParams.has("masked")) {
    const masked = kept.masked(Number(url.searchParams.get("id")));
    if (masked === undefined) return errorReply(404, "no such request");
    return Response.json(masked, { headers });
  }
  if (own === "request") {
    const text = kept.text(Number(url.searchParams.get("id")));
    if (text === undefined) return errorReply(404, "no such request");
    return new Response(text, { headers: { ...headers, "content-type": "text/plain" } });
  }
  const since = Number(url.searchParams.get("since") ?? 0);
  const snapshot = events.snapshot(Number.isSafeInteger(since) ? since : 0);
  const policy = watchPolicy();
  const known = policy.known ? knownValues().length : 0;
  const watch = { terms: policy.terms.length, action: policy.action, known };
  return Response.json({ ...snapshot, watch, sessions: names.list() }, { headers });
}

// Which parts of the texts sent here were masked in the session's own chat, for
// a harness to mark in a reply. The newest request carries the whole chat.
async function marks(request: Request, kept: SentRequests): Promise<Response> {
  const raw = await request.text();
  if (raw.length > MARKS_CHARS_MAX) return errorReply(413, "too much text");
  let body: { session?: unknown; texts?: unknown } | null;
  try {
    body = JSON.parse(raw);
  } catch {
    return errorReply(400, "not JSON");
  }
  const { session, texts } = body ?? {};
  if (typeof session !== "string" || !session || !Array.isArray(texts))
    return errorReply(400, "needs a session and texts");
  const last = kept
    .list()
    .requests.find((sent) => sent.main && !sent.agent && sent.session === shortSession(session));
  const standIns = (last && kept.masked(last.id)) ?? [];
  const parts = maskedParts(
    standIns.map((value) => value.standIn),
    texts.filter((text) => typeof text === "string"),
  );
  return Response.json({ parts }, { headers: { "cache-control": "no-store" } });
}

// What the session is called, from the traffic around it (titles.ts): the
// user's own name first, then the agent's naming request, then nothing, for an
// agent that names none. Returns what the user named, so a model title never
// stands over it.
function nameSession(
  names: SessionNames,
  session: { id: string; client: string } | undefined,
  scanned: Scanned,
  subagent: boolean,
): string | undefined {
  // A subagent's first prompt is its parent's errand, not the session's subject.
  if (!session || subagent) return undefined;
  const renamed = renamedIn(scanned.object);
  if (renamed) {
    names.title(session.id, renamed, USER);
    return renamed;
  }
  // An agent that names no session of its own still gets one, from what was
  // asked first. A real title replaces this when it arrives.
  const about = firstPrompt(scanned.object);
  // A title reaches the dashboard, which must never carry a real value, so one
  // taken from a prompt the watch list is not satisfied with is not taken. A
  // name is worth less than the promise it would break.
  if (about && !watchHits(scanned, about)) names.title(session.id, about, GUESS);
  // A naming request no pattern recognised: say so, so a reworded agent costs
  // titles out loud rather than in silence. The prompt itself is not logged.
  if (!titleAsk(scanned.object) && looksLikeNaming(scanned.object))
    log("session naming: a naming request was not recognised; session left unnamed");
  return undefined;
}

// Whether the watch list finds anything in text that is about to be shown
// rather than sent: a session name from a prompt, say. Known values are not
// counted: they were masked already, so the prompt holds their stand-ins.
function watchHits(scanned: Scanned, text: string): boolean {
  const policy = watchPolicy();
  const known = policy.known ? knownValues() : [];
  const target = { body: scanned.object, path: "", search: "" };
  return findWatched(policy, known, target).some((hit) => text.includes(hit.value));
}

// The watch list's check of what is about to go out (watch.ts). The refusal,
// when the list says to block; undefined when the request may go. The log and
// the dashboard name the place, never the string.
function watchOutgoing(
  events: EventLog,
  context: Context,
  scanned: Scanned,
  sent: { rest: string; search: string },
): Response | undefined {
  if (scanned.tags.has("pii") || scanned.tags.has("all")) return undefined;
  const policy = watchPolicy();
  const known = policy.known ? knownValues() : [];
  const target = { body: scanned.object, path: sent.rest, search: sent.search };
  const hits = findWatched(policy, known, target);
  if (hits.length === 0) return undefined;
  const places = [...new Set(hits.map((hit) => hit.where))].join(", ");
  for (const hit of hits) {
    const action = hit.source === "watch" ? policy.action : policy.knownAction;
    const { value: term, source, where, start } = hit;
    events.leaked(context, { term, source, where, start }, action);
  }
  log(`watch list: ${hits.length} hit(s) in the request to ${context.route} (${places})`);
  const blocking =
    (policy.action === "block" && hits.some((hit) => hit.source === "watch")) ||
    (policy.knownAction === "block" && hits.some((hit) => hit.source === "known"));
  if (!blocking) return undefined;
  return refuse(
    403,
    `watch list: a watched string is in the request (${places}), not sending it. If it ` +
      `should go, the user can include ${allowHint("pii")}.`,
  );
}

// A turn of the conversation itself, not a side request beside it (a title,
// a summary, a quota check): one that offers the agent's tools.
function isMainRequest(body: unknown): boolean {
  const tools = (body as { tools?: unknown } | undefined)?.tools;
  return Array.isArray(tools) && tools.length > 0 && titleAsk(body) === undefined;
}

// The agent's retrieve tool, when this request offers it and the proxy has a
// store to keep outputs in. What is kept is the output as forwarded, so
// redacted: nothing leaves this process that was not already sent.
function retrievalFor(
  body: Record<string, unknown>,
  originals: Originals | undefined,
): Retrieval | undefined {
  const tool = originals && offeredTool(body);
  if (!tool) return;
  return {
    tool,
    keep: (text) => {
      const id = outputId(text);
      originals!.keep(id, text);
      return id;
    },
  };
}

const NOT_SHAPED: Forwarded = {
  body: undefined,
  on: undefined,
  masked: 0,
  compacted: 0,
  deduped: 0,
  savedChars: 0,
  savedCost: 0,
};

// A scanned request: the status badge, what it masked, the request itself, and the
// text as sent.
function recordScan(
  stores: { book: ReturnType<typeof createStatusBook>; events: EventLog; kept: SentRequests },
  context: Context,
  scanned: Scanned,
  shaping?: boolean,
  shaped: Forwarded = NOT_SHAPED,
): number | undefined {
  const { counts, prompts, tags, label, unguarded } = scanned;
  const trust = { ...label, unguarded: unguarded.length };
  const standIns = scanned.activity.flatMap((event) =>
    event.type === "masked" ? [event.standIn] : [],
  );
  // A Pi sub agent has a session id, and so a badge, of its own.
  const agent = context.sender === context.session ? context.agent?.id : undefined;
  if (counts)
    stores.book.record(context.sender, context.route, counts, prompts, tags, trust, shaping, {
      standIns,
      agent,
    });
  let fresh = 0;
  for (const event of scanned.activity)
    if (stores.events.record(context, event, scanned.body, standIns)) fresh++;
  stores.events.request(context, scanned.scanMs, fresh, shaped);
  if (scanned.body === undefined) return undefined;
  return stores.kept.record(
    context,
    scanned.body,
    isMainRequest(scanned.object),
    maskedIn(scanned),
  );
}

// journalLine for a scanned request, with what its redaction withheld.
function scannedLine(
  route: string,
  rest: string,
  status: number,
  scanned: Scanned,
  shaped: Forwarded,
): string {
  const { scanMs, tags, hits, activity } = scanned;
  const withheld = activity.reduce((sum, e) => sum + (e.type === "withheld" ? e.chars : 0), 0);
  return journalLine(route, rest, status, scanMs, tags, hits, shaped, withheld);
}

// Each value a request masked, once, as the dashboard marks it there.
function maskedIn(scanned: Scanned): MaskedValue[] {
  const values = new Map<string, MaskedValue>();
  for (const event of scanned.activity) {
    if (event.type !== "masked" || values.has(event.standIn)) continue;
    values.set(event.standIn, {
      standIn: event.standIn,
      kind: kindOf(event),
      rule: event.ruleId,
      preview: preview(event.value),
    });
  }
  return [...values.values()];
}

// The upstream reply with stand-ins in tool calls swapped back, or a refusal
// when a model reply cannot be checked. `line` is the start of its log line;
// `tap` gets what the swaps did, for the dashboard.
// `asked` is whether the request carried a body: a reply to one may be a
// model's answer, a reply to a GET (a models list) is not.
async function relayReply(
  upstream: Response,
  { format, asked }: { format: Format | undefined; asked: boolean },
  tags: Set<string>,
  line: string,
  tap: (event: ActivityEvent) => unknown,
  counted: (usage: Usage | undefined) => string = () => "",
  hooks: ReplyHooks = NO_HOOKS,
): Promise<Response> {
  // A client following a redirect resends its original, unredacted body to
  // the new URL, around the proxy: refuse it, and never pass its Location.
  if (upstream.status >= 300 && upstream.status < 400) {
    await upstream.body?.cancel();
    return refuse(502, `upstream redirected (${upstream.status}), refusing to pass it on`);
  }
  // ChatGPT's Codex backend streams SSE with no content-type at all: type
  // such a reply by how it starts, so it is read rather than refused.
  if (format && upstream.ok && upstream.body && !upstream.headers.has("content-type"))
    upstream = await typedByContent(upstream, upstream.body);
  const headers = new Headers(upstream.headers);
  headers.delete("content-encoding");
  headers.delete("content-length");
  const init = { status: upstream.status, headers };
  const contentType = upstream.headers.get("content-type") ?? "";
  if (format && upstream.body && contentType.includes("text/event-stream")) {
    const stream = rewriteSse(
      upstream.body,
      format,
      tags,
      (swapped, usage) => {
        saveDecisive();
        log(`${line} swapped=${swapped}${counted(usage)} (stream)`);
      },
      tap,
      hooks,
    );
    return new Response(stream, init);
  }
  if (format && contentType.includes("json") && upstream.ok) {
    const parsed = await swapJsonReply(upstream, format, tags, tap, hooks);
    if (parsed instanceof Response) return parsed;
    hooks.listen(parsed.body);
    saveDecisive();
    log(`${line} swapped=${parsed.swapped}${counted(usageOf(format, parsed.body))}`);
    // Always re-serialized: a blocked call changes arguments without a swap.
    return new Response(JSON.stringify(parsed.body), init);
  }
  // A successful model reply in a shape not read here could carry tool
  // calls no guard saw. Errors and non-model routes pass as they are.
  if (format && upstream.ok && upstream.body) {
    await upstream.body.cancel();
    return refuse(502, `upstream reply type ${contentType.split(";")[0]} cannot be checked`);
  }
  if (!format && upstream.ok && upstream.body) return relayUnread(upstream, init, line, asked);
  log(line);
  return new Response(upstream.body, init);
}

// How far into an untyped reply typedByContent looks before it gives up.
const SNIFF_BYTES_MAX = 64 * 1024;

// `upstream` again, with a content-type taken from its first non-blank
// characters: an SSE field or comment, or a JSON object. Anything else stays
// untyped, and is refused as before. The bytes read to decide are replayed
// ahead of the rest, so nothing of the reply is lost.
async function typedByContent(upstream: Response, body: ReadableStream<Uint8Array>) {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  const seen: Uint8Array[] = [];
  let head = "";
  let size = 0;
  while (head.length < 8 && size < SNIFF_BYTES_MAX) {
    const { done, value } = await reader.read();
    if (done) break;
    seen.push(value);
    size += value.length;
    head = (head + decoder.decode(value, { stream: true })).trimStart();
  }
  const type = /^(?:(?:event|data|id|retry)?:)/.test(head)
    ? "text/event-stream"
    : head.startsWith("{")
      ? "application/json"
      : undefined;
  const headers = new Headers(upstream.headers);
  if (type) headers.set("content-type", type);
  const replay = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of seen) controller.enqueue(chunk);
    },
    async pull(controller) {
      const { done, value } = await reader.read();
      if (done) controller.close();
      else controller.enqueue(value);
    },
    cancel: (reason) => reader.cancel(reason),
  });
  return new Response(replay, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers,
  });
}

// Top-level keys of model replies in the formats not read here: completions
// and Ollama (choices, message, response), Gemini (candidates), Anthropic and
// Responses lookalikes (content, output).
const MODEL_REPLY_KEYS = ["choices", "message", "response", "candidates", "content", "output"];

// A successful reply on a path formatForPath does not know. A model reply
// there (a stream, or JSON shaped like one) is refused: no guard read its
// tool calls. Anything else (model lists, health checks) passes.
async function relayUnread(upstream: Response, init: ResponseInit, line: string, asked: boolean) {
  const contentType = upstream.headers.get("content-type") ?? "";
  if (/event-stream|ndjson/.test(contentType)) {
    await upstream.body?.cancel();
    return refuse(502, "streamed reply on a path this proxy does not read, refusing it unchecked");
  }
  // Answering a body with something not JSON (Bedrock's event stream, plain
  // text, no type at all) could be a model's reply in a shape not read here.
  if (asked && !contentType.includes("json")) {
    await upstream.body?.cancel();
    const type = contentType.split(";")[0] || "untyped";
    return refuse(502, `${type} reply on a path this proxy does not read, refusing it unchecked`);
  }
  if (!contentType.includes("json")) {
    log(line);
    return new Response(upstream.body, init);
  }
  const text = await readCapped(upstream.body, REPLY_BYTES_MAX);
  if (text === undefined) return refuse(502, `upstream reply over ${REPLY_BYTES_MAX} bytes`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = undefined;
  }
  // Gemini streams without SSE as one JSON array of replies: read each.
  const replies = Array.isArray(parsed) ? parsed : [parsed];
  if (replies.some((one) => isRecord(one) && MODEL_REPLY_KEYS.some((key) => key in one)))
    return refuse(502, "model reply on a path this proxy does not read, refusing it unchecked");
  log(line);
  return new Response(text, init);
}

async function swapJsonReply(
  upstream: Response,
  format: Format,
  tags: Set<string>,
  tap: (event: ActivityEvent) => unknown,
  hooks: ReplyHooks,
): Promise<{ body: Record<string, unknown>; swapped: number } | Response> {
  const text = await readCapped(upstream.body, REPLY_BYTES_MAX);
  if (text === undefined) return refuse(502, `upstream reply over ${REPLY_BYTES_MAX} bytes`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return refuse(502, "upstream reply is not valid JSON, refusing to pass unchecked tool calls");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
    return refuse(502, "upstream reply is not a JSON object, refusing to pass it unchecked");
  const body = parsed as Record<string, unknown>;
  // Before the swap, which puts the real values in place.
  hooks.think(thinkingOfBody(format, body));
  partsOfBody(format, body).forEach(hooks.say);
  try {
    return { body, swapped: observeActivity(tap, () => swapResponseBody(format, body, tags)) };
  } catch (error) {
    // Half-swapped, with blocked calls maybe still intact: never pass on.
    return refuse(
      502,
      `reply rewriting failed (${(error as Error).name}), refusing to pass unchecked tool calls`,
    );
  }
}

// Longest a stop waits for in-flight replies. modules/ithildin.nix sets
// TimeoutStopSec above it.
export const DRAIN_MS = 300_000;

// handover: this process is a supervisor's worker (supervise.ts) and may bind
// the port while the worker before it still holds it.
export type Options = { port: number; routesFile: string | undefined; handover?: boolean };

// Settings from flags, then environment, then defaults. A port that is not
// a whole number in range stops startup: listening somewhere unexpected
// would leave agents pointed at nothing, or at something else.
export function readOptions(
  argv: string[],
  env: Record<string, string | undefined>,
  exists: (file: string) => boolean,
): Options {
  const arg = (name: string): string | undefined => {
    const index = argv.indexOf(`--${name}`);
    return index >= 0 ? argv[index + 1] : undefined;
  };
  const text = arg("port") ?? env.ITHILDIN_PORT ?? "18733";
  const port = Number(text);
  if (!/^\d+$/.test(text) || port < 1 || port > 65_535)
    throw new Error(`ithildin: invalid port ${JSON.stringify(text)}`);
  const defaultRoutes = path.join(configHome(env), NAME, "routes.json");
  const routesFile =
    arg("routes") ?? env.ITHILDIN_ROUTES ?? (exists(defaultRoutes) ? defaultRoutes : undefined);
  return { port, routesFile, ...(argv.includes("--handover") ? { handover: true } : {}) };
}

// Networks and clones change under a running proxy; values only join. The
// self-test re-runs on the same beat, so a rule or inventory that stops
// masking mid-run closes the gate (and turns the badges red) within minutes.
const IDENTITY_REFRESH_MS = 300_000;

// Port 0 picks a free port (tests); the bound one is on the server.
export function start(
  options: Options,
  fetchUpstream: typeof fetch = fetch,
): { server: ReturnType<typeof Bun.serve>; drain: () => Promise<void>; proven: Promise<void> } {
  const routes = loadRoutes(options.routesFile);
  initEngine();
  missKeeper = (miss) => keepMiss(miss);
  tidyMisses();
  scanPool?.close();
  scanPool = new ScanPool(scanThreadCount(), identityEntries(), log);
  if (scanPool.size > 0) log(`scanning on ${scanPool.size} threads`);
  if (!stripThinkingOn())
    log("strip-thinking off: thinking before the last typed turn is sent as it came");
  if (aliasStyle() === "tokens")
    log("aliases are tokens: nothing is swapped back, tools run with the tokens the model wrote");
  const handler = createHandler(routes, fetchUpstream, REDACTORS, true);
  // Bound before any timer starts, so a taken port leaves nothing running.
  const server = listen(options.port, handler, options.handover === true);
  setOwnPort(server.port ?? options.port);
  const saving = setInterval(saveScanCache, 30_000);
  saving.unref();
  const selfTestRequest = () => new Request("http://127.0.0.1/selftest");
  const refreshing = setInterval(() => {
    if (refreshIdentity()) {
      log("identity inventory grew");
      scanPool?.setInventory(identityEntries());
    }
    void handler(selfTestRequest());
  }, IDENTITY_REFRESH_MS);
  refreshing.unref();
  log(`listening on http://127.0.0.1:${server.port} (routes: ${Object.keys(routes).join(", ")})`);
  log(`dashboard on http://${DASHBOARD_HOST}:${server.port}${DASHBOARD_PATH}`);
  // Requests are refused until this passes; agents retry refused requests.
  const proven = handler(selfTestRequest()).then(() => undefined);
  // A rules edit restarts the proxy. Stop taking requests but let streaming
  // replies finish, so the edit does not cut a response off mid-turn; agents
  // retry the refused connections.
  const drain = async (): Promise<void> => {
    clearInterval(saving);
    clearInterval(refreshing);
    saveScanCache();
    log("draining in-flight requests");
    await server.stop(false);
    scanPool?.close();
  };
  return { server, drain, proven };
}

// A port already taken stops startup with that, not the runtime's stack.
// Shared only in a handover: on its own, a second proxy on the port is a
// mistake to report, not a listener to split requests with.
function listen(
  port: number,
  handler: (request: Request) => Promise<Response>,
  reusePort: boolean,
): ReturnType<typeof Bun.serve> {
  try {
    return Bun.serve({ hostname: "127.0.0.1", port, reusePort, idleTimeout: 255, fetch: handler });
  } catch (error) {
    if ((error as { code?: string }).code !== "EADDRINUSE") throw error;
    throw new Error(`ithildin: port ${port} is in use (another ithildin running?)`);
  }
}

// `ithildin selftest`: runs the self-test inside the proxy that is
// running now, so a pass means that process masks, not a fresh copy.
export async function selfTestCli(port: number, fetchProxy: typeof fetch = fetch): Promise<number> {
  let report: SelfTest;
  try {
    report = (await (await fetchProxy(`http://127.0.0.1:${port}/selftest`)).json()) as SelfTest;
  } catch (error) {
    process.stdout.write(`ithildin: not answering on port ${port} (${(error as Error).message})\n`);
    return 1;
  }
  // Something else on the port can answer JSON too.
  if (typeof report?.ok !== "boolean" || !Array.isArray(report.failures)) {
    process.stdout.write(`ithildin: port ${port} answered, but not with a self-test\n`);
    return 1;
  }
  process.stdout.write(
    report.ok
      ? `ok: an AWS key, a GitHub token and an email were masked before the provider, and a tool ` +
          `call got the real email back (${report.ms}ms)\n`
      : `FAILED: ${report.failures.join("; ")}\n`,
  );
  return report.ok ? 0 : 1;
}
