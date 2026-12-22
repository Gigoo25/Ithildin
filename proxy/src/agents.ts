// Which of a session's agents sent a request. Claude's subagents share their
// parent's session id, so without this the dashboard gave the whole session the title
// and the conversation of whichever of them spoke last.

import { createHash } from "node:crypto";
import type { Format } from "./redact.ts";
import { forkedAt, isSubagent } from "./shape.ts";
import { firstPrompt } from "./titles.ts";

export interface Agent {
  // The same on every request of one subagent.
  id: string;
  // What it was asked, masked like the request it is read from.
  name: string;
}

// A Pi subagent is a process of its own, with its own session id, and says whose
// it is (sessionOf in server.ts).
export function childAgent(id: string, body: unknown): Agent {
  return {
    id: createHash("sha1").update(id).digest("hex").slice(0, 8),
    name: firstPrompt(body) ?? "Subagent",
  };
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
  return { id, name: forked >= 0 ? "Fork" : (firstPrompt(body) ?? "Subagent") };
}
