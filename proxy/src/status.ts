// What the proxy did for each conversation, for the agents' status badges.
// Claude's status line and Pi's footer render the same text, built here, so
// the two cannot drift. It is read at a glance, so it is words, not codes,
// and it says only what the reader would act on:
//
//   ITHILDIN ON · 41 masked (+6) · 4 withheld · \u26a0 untrusted · \u26a0 1 unguarded tool · +pii
//
//   masked     distinct values swapped for stand-ins or generalized
//   withheld   tool results that read a protected file, search lines that
//              came from one, and inline images; the dashboard has the split
//   (+N)       added since the user's latest prompt (all kinds)
//   \u26a0 untrusted  the conversation has read content from outside the
//              machine, so commands that send data off it are blocked (trust.ts)
//   \u26a0 private    the model has seen a secret file, or a command copied
//              one: sends are blocked the same way
//   \u26a0 N hidden   runs of invisible text in what came in, shown to the
//              model marked (hidden.ts); they make it untrusted too
//   \u26a0 N unguarded tools  tools the agent offers that act but that no
//              guard reads
//   +pii       allow tags the user's latest prompt carries (+pii, +secrets,
//              +all, +protected, +send, +once), and +images while the
//              session's image switch is on. This is how the user sees one
//              landed.
//   N sub agents: M more masked, W withheld
//              Claude's sub agents since the latest prompt, and what they had
//              masked that the conversation itself has not
//   shaping off  the session opted out of context shaping; on says nothing
//
// Counts cover the whole conversation, since every request carries all of
// it. Zero kinds are left out. With nothing hidden it reads
// "ITHILDIN ON · nothing masked · 3 req": the request count ticks every turn,
// so a quiet badge still shows the proxy is in the path. Once something is
// masked the moving counts show that, and the request count is left out.
//
// Conversations are keyed by the agent's session id: Claude sends
// X-Claude-Code-Session-Id, Pi's footer adds x-ithildin-session (stripped before
// forwarding). Without one, the route's latest conversation stands in.
// Claude's sub agents share their parent's session id, so they are told apart
// and kept beside its counts: a sub agent's own few would replace them.

import { type PlanLimits, planLimits } from "./limits.ts";
import type { Counts } from "./redact.ts";

export interface Status extends Counts {
  route: string;
  // Hits since the latest typed prompt.
  turn: number;
  // Requests scanned for this conversation since the proxy started.
  requests: number;
  // Allow tags in force for the latest prompt, as badgeText shows them.
  allowed: string[];
  // The conversation has read outside content (trust.ts).
  untrusted: boolean;
  // The conversation has seen or copied a secret file (trust.ts).
  private: boolean;
  // Tools offered that act and that no guard reads (trust.ts).
  unguarded: number;
  // Context shaping on for the latest request (shape.ts); undefined before
  // this conversation has sent one, or when the client named no session.
  shaping?: boolean | undefined;
  badge: string;
}

// What one request masked, and the sub agent that sent it, if one did.
export interface Sender {
  standIns?: readonly string[];
  agent?: string | undefined;
}

interface SubAgent {
  standIns: readonly string[];
  withheld: number;
  hidden: number;
  trust: Trust;
}

interface Entry {
  counts: Counts;
  tags: ReadonlySet<string>;
  trust: Trust;
  shaping: boolean | undefined;
  standIns: ReadonlySet<string>;
  // By id, those seen since the latest typed prompt.
  agents: Map<string, SubAgent>;
  requests: number;
  status: Status;
  prompts: number;
  total: number;
  // The total when the latest typed prompt arrived.
  baseline: number;
}

// What trust.ts found: the conversation's labels, and unguarded tools offered.
export interface Trust {
  untrusted?: boolean;
  private?: boolean;
  unguarded?: number;
}

// Bounds memory across many short sessions; the oldest are dropped first.
const MAX_SESSIONS = 256;

// The engine's tag set names the categories [allow-all] opens as well; the
// badge shows what the user typed.
export function allowLabels(tags: ReadonlySet<string>): string[] {
  if (tags.has("all")) return ["all"];
  const once = [...tags].some((tag) => tag.startsWith("once:")) ? ["once"] : [];
  return (["pii", "secret", "protected", "send", "images", "raw"] as const)
    .filter((tag) => tags.has(tag))
    .map((tag): string => (tag === "secret" ? "secrets" : tag))
    .concat(once);
}

// `shaping`: whether context shaping was on for the last request of this
// conversation. undefined when no request has been seen, so a badge never
// claims a layer is off before the proxy has shaped anything.
export function badgeText(
  counts: Counts,
  turn: number,
  requests = 0,
  allowed: readonly string[] = [],
  trust: Trust = {},
  shaping?: boolean,
  agents?: string,
): string {
  const withheld = withheldIn(counts);
  const added = turn > 0 ? ` (+${turn})` : "";
  const parts = [
    counts.masked > 0 && `${counts.masked} masked${added}`,
    withheld > 0 && `${withheld} withheld${counts.masked > 0 ? "" : added}`,
  ].filter((part) => part !== false);
  if (parts.length === 0)
    parts.push("nothing masked", ...(requests > 0 ? [`${requests} req`] : []));
  if (agents) parts.push(agents);
  const tools = trust.unguarded ?? 0;
  if (trust.untrusted) parts.push("\u26a0 untrusted");
  if (trust.private) parts.push("\u26a0 private");
  if (counts.hidden) parts.push(`\u26a0 ${counts.hidden} hidden`);
  if (tools > 0) parts.push(`\u26a0 ${tools} unguarded tool${tools === 1 ? "" : "s"}`);
  if (allowed.length > 0) parts.push(allowed.map((tag) => `+${tag}`).join(" "));
  if (shaping === false) parts.push("shaping off");
  return ["ITHILDIN ON", ...parts].join(" · ");
}

const withheldIn = (counts: Counts) => counts.files + counts.lines + counts.images;

function agentsText(agents: readonly SubAgent[], known: ReadonlySet<string>): string {
  const more = new Set(agents.flatMap((agent) => agent.standIns.filter((one) => !known.has(one))));
  const withheld = agents.reduce((sum, agent) => sum + agent.withheld, 0);
  const did = [more.size > 0 && `${more.size} more masked`, withheld > 0 && `${withheld} withheld`];
  const text = did.filter(Boolean).join(", ");
  return `${agents.length} sub agent${agents.length === 1 ? "" : "s"}${text ? `: ${text}` : ""}`;
}

function statusOf(route: string, entry: Omit<Entry, "status">): Status {
  const { counts, total, baseline, requests, shaping } = entry;
  const agents = [...entry.agents.values()];
  // Compaction can shrink the total below the baseline.
  const turn = Math.max(0, total - baseline);
  const allowed = allowLabels(entry.tags);
  // A warning holds for the whole session, whichever of its agents met it.
  const all = [entry.trust, ...agents.map((agent) => agent.trust)];
  const trust = {
    untrusted: all.some((one) => one.untrusted),
    private: all.some((one) => one.private),
    unguarded: Math.max(...all.map((one) => one.unguarded ?? 0)),
  };
  const hidden = agents.reduce((sum, agent) => sum + agent.hidden, counts.hidden ?? 0);
  const shown = hidden > 0 ? { ...counts, hidden } : counts;
  const beside = agents.length > 0 ? agentsText(agents, entry.standIns) : undefined;
  const badge = badgeText(shown, turn, requests, allowed, trust, shaping, beside);
  return { ...shown, route, turn, requests, allowed, ...trust, shaping, badge };
}

const NOTHING: Counts = { masked: 0, files: 0, lines: 0, images: 0 };

export function createStatusBook() {
  const sessions = new Map<string, Entry>();
  const routes = new Map<string, Status>();
  // Plan usage is the account's, not the conversation's: one reading per route.
  const plans = new Map<string, PlanLimits>();

  return {
    // prompts: typed user prompts in the request, which mark a new turn.
    // tags: the request's allow tags (requestAllowTags).
    record(
      session: string | undefined,
      route: string,
      counts: Counts,
      prompts: number,
      tags: ReadonlySet<string> = new Set(),
      trust: Trust = {},
      shaping?: boolean,
      { standIns = [], agent }: Sender = {},
    ): void {
      const key = session ?? `route:${route}`;
      const previous = sessions.get(key);
      const requests = (previous?.requests ?? 0) + 1;
      let entry: Omit<Entry, "status">;
      if (agent) {
        const agents = new Map(previous?.agents);
        const hidden = counts.hidden ?? 0;
        agents.set(agent, { standIns, withheld: withheldIn(counts), hidden, trust });
        const unseen = { counts: NOTHING, tags, trust: {}, shaping, standIns: new Set<string>() };
        entry = { ...unseen, prompts: 0, total: 0, baseline: 0, ...previous, agents, requests };
      } else {
        const total = counts.masked + withheldIn(counts);
        const isNewPrompt = prompts > (previous?.prompts ?? 0);
        // A conversation first seen here counts from zero: all of it is new.
        const baseline = !previous ? 0 : isNewPrompt ? previous.total : previous.baseline;
        const agents = isNewPrompt || !previous ? new Map<string, SubAgent>() : previous.agents;
        const own = { counts, tags, trust, shaping, standIns: new Set(standIns), agents };
        entry = { ...own, requests, prompts, total, baseline };
      }
      const status = statusOf(route, entry);
      sessions.delete(key);
      sessions.set(key, { ...entry, status });
      if (sessions.size > MAX_SESSIONS) sessions.delete(sessions.keys().next().value!);
      routes.set(route, status);
    },

    // A subscription's 5-hour and weekly usage, from a reply's headers
    // (limits.ts). A reply that names none leaves the last reading standing.
    noteLimits(route: string, headers: Headers): void {
      const limits = planLimits(headers);
      if (limits) plans.set(route, limits);
    },

    limits(route: string | undefined): PlanLimits | undefined {
      return route ? plans.get(route) : undefined;
    },

    // A named session answers for itself: an unseen one has no status (the
    // route fallback showed a new Pi session another one's flags and tags).
    lookup(session: string | undefined, route: string | undefined): Status | undefined {
      if (session) return sessions.get(session)?.status;
      return route ? routes.get(route) : undefined;
    },
  };
}
