// Which requests a subagent sent, and which of the consent tags in them count.
//
// The user turns of a subagent are the main model's words: its brief, and each
// message sent to it later. Read as typed, a brief quoting a tag (a refusal
// notice names one) lifted masking for the subagent. Claude Code's subagents
// share their parent's session, so it was also remembered as the user's latest
// prompt: two briefs did that on 2027-01-01, and the main chat took the grant
// over at its next compaction. A tag there counts only while the user's own
// latest prompt, or the session, holds the same one: the main model can pass a
// grant on, not make one.

import { createHash } from "node:crypto";
import type { Format } from "./redact.ts";

type Fields = Record<string, unknown>;

function record(value: unknown): Fields | undefined {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Fields)
    : undefined;
}

// A Claude Code subagent, by the billing header it puts first in its system
// prompt, the same on every request of the conversation. A fork is one too.
export function isSubagent(format: Format, body: Fields): boolean {
  if (format !== "anthropic" || !Array.isArray(body.system)) return false;
  const text = record(body.system[0])?.text;
  return typeof text === "string" && text.includes("cc_is_subagent=true");
}

// Where a Claude Code fork's own conversation starts: the user turn that tells
// it it is a fork, after the history it inherited. -1 when there is none.
export function forkedAt(list: unknown[]): number {
  return list.findIndex((item) => {
    const entry = record(item);
    if (entry?.role !== "user" || !Array.isArray(entry.content)) return false;
    return entry.content.some((block) => {
      const text = record(block)?.text;
      return typeof text === "string" && text.startsWith("<fork-boilerplate>");
    });
  });
}

const REMEMBERED_MAX = 256;

function remember<T>(map: Map<string, T>, key: string, value: T): void {
  map.delete(key);
  map.set(key, value);
  if (map.size > REMEMBERED_MAX) map.delete(map.keys().next().value!);
}

// A Pi subagent is a process with a session id of its own, and names its
// parent's in the same header (sessionOf in server.ts), on every request.
const parents = new Map<string, string>();

export function noteParent(session: string, parent: string): void {
  remember(parents, session, parent);
}

// Every tag and switch the proxy reads from a prompt, in one shape.
const ANY_TAG = /\[(allow|mask|raw|shape)(?:-([a-z]+))?(?::([a-z0-9]+))?\]/gi;
const SAME_TAG: Record<string, string> = { secrets: "secret", image: "images" };

// What the user held when each text holding a tag was sent. Asked again on
// every request, a long run would lose at the user's next prompt what it was
// given, and its history would change under it (turnTags in redact.ts).
const heldAt = new Map<string, Set<string>>();

function earned(text: string, fresh: boolean, session: string, held: () => Set<string>): string {
  if (text.search(ANY_TAG) < 0) return text;
  const key = createHash("sha256").update(`${session}\0${text}`).digest("hex");
  let grants = fresh ? undefined : heldAt.get(key);
  if (!grants) {
    grants = held();
    remember(heldAt, key, grants);
  }
  const open = grants;
  return text.replace(ANY_TAG, (tag, kind: string, name?: string, rest?: string) => {
    const word = name?.toLowerCase() ?? "";
    const grant = word === "once" ? `once:${rest?.toLowerCase()}` : (SAME_TAG[word] ?? word);
    const opens = kind.toLowerCase() === "allow" && rest?.toLowerCase() !== "mask";
    // Not cut out whole: what is left could close up into another tag.
    return opens && open.has(grant) ? tag : "(tag)";
  });
}

// The model has not answered it yet, so it was sent just now.
function isNewest(list: unknown[], at: number): boolean {
  return list
    .slice(at + 1)
    .every((item) => ["user", "system", "developer"].includes(String(record(item)?.role)));
}

// The request as its tags are read: a subagent's with the tags nobody granted
// taken out, any other as it is. Only for reading tags, never for sending.
// `held` names what the user has open in a session.
export function withEarnedTags(
  format: Format,
  body: Fields,
  session: string | null | undefined,
  held: (session: string) => Set<string>,
): Fields {
  const parent = session ? parents.get(session) : undefined;
  const shared = isSubagent(format, body);
  if (!shared && parent === undefined) return body;
  const user = parent ?? session ?? undefined;
  const read = (text: string, fresh: boolean) =>
    earned(text, fresh, session ?? "", () => (user ? held(user) : new Set()));
  const key = format === "responses" ? "input" : "messages";
  const list = body[key];
  if (typeof list === "string") return { ...body, [key]: read(list, true) };
  if (!Array.isArray(list)) return body;
  // A fork's inherited turns hold what the user really typed.
  const own = shared ? Math.max(forkedAt(list), 0) : 0;
  const out = list.map((item: unknown, i) => {
    const entry = record(item);
    if (i < own || entry?.role !== "user") return item;
    const fresh = isNewest(list, i);
    const { content } = entry;
    if (typeof content === "string") return { ...entry, content: read(content, fresh) };
    if (!Array.isArray(content)) return item;
    const blocks = content.map((block: unknown) => {
      const text = record(block)?.text;
      return typeof text === "string" ? { ...record(block), text: read(text, fresh) } : block;
    });
    return { ...entry, content: blocks };
  });
  return { ...body, [key]: out };
}
