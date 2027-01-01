// Which of a session's agents sent a request. Claude's subagents share their
// parent's session id, so without this the dashboard gave the whole session the title
// and the conversation of whichever of them spoke last.

import { createHash } from "node:crypto";
import type { Format } from "./redact.ts";
import { forkedAt, isSubagent } from "./subagent.ts";
import { firstPrompt } from "./titles.ts";

export interface Agent {
  // The same on every request of one subagent.
  id: string;
  // What it was asked, masked like the request it is read from.
  name: string;
  // More of the same, for the dashboard to find the call that started it: the
  // name is only its first sentence.
  brief?: string;
  model?: string;
}

// Enough to tell briefs apart, small enough for every entry of the request list.
export const BRIEF_CHARS = 500;

// What the first user turn with words of its own asks. Reminders sit beside the
// prompt, before or after it, and a fork's directive follows its boilerplate.
function briefOf(list: unknown): string | undefined {
  if (!Array.isArray(list)) return undefined;
  for (const item of list) {
    const message = item as { role?: unknown; content?: unknown } | null;
    if (message?.role !== "user") continue;
    const content = Array.isArray(message.content) ? message.content : [message.content];
    const texts = content.map((block) => {
      const text = typeof block === "string" ? block : (block as { text?: unknown } | null)?.text;
      if (typeof text !== "string") return "";
      return text
        .replace(/<(system-reminder|fork-boilerplate)>[\s\S]*?<\/\1>/g, "")
        .replace(/^\s*Your directive:/, "")
        .trim();
    });
    const last = texts.findLast((text) => text !== "");
    if (last) return last.slice(0, BRIEF_CHARS);
  }
  return undefined;
}

function described(id: string, name: string, body: unknown, list: unknown): Agent {
  const brief = briefOf(list);
  const { model } = (body ?? {}) as { model?: unknown };
  return {
    id,
    name,
    ...(brief ? { brief } : {}),
    ...(typeof model === "string" && model ? { model } : {}),
  };
}

// A Pi subagent is a process of its own, with its own session id, and says whose
// it is (sessionOf in server.ts).
export function childAgent(id: string, body: unknown): Agent {
  const { messages, input } = (body ?? {}) as { messages?: unknown; input?: unknown };
  const hash = createHash("sha1").update(id).digest("hex").slice(0, 8);
  return described(hash, firstPrompt(body) ?? "Subagent", body, messages ?? input);
}

// The subagent a redacted request comes from; undefined for the session's own.
export function agentOf(format: Format | undefined, body: unknown): Agent | undefined {
  if (!format || !body || typeof body !== "object") return undefined;
  const fields = body as Record<string, unknown>;
  if (!isSubagent(format, fields) || !Array.isArray(fields.messages)) return undefined;
  const list = fields.messages as unknown[];
  // A fork starts with its parent's history: the turn that made it one is its own.
  const forked = forkedAt(list);
  const own =
    forked >= 0 ? list[forked] : list.find((item) => (item as { role?: unknown })?.role === "user");
  // The cache marker moves between requests of one conversation.
  const text = JSON.stringify(own ?? null, (key, value) =>
    key === "cache_control" ? undefined : value,
  );
  const id = createHash("sha1").update(text).digest("hex").slice(0, 8);
  const name = forked >= 0 ? "Fork" : (firstPrompt(body) ?? "Subagent");
  return described(id, name, body, forked >= 0 ? [own] : list);
}
