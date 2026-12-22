import { describe, expect, it } from "bun:test";
import { agentOf } from "./agents.ts";
import { DASHBOARD_HTML } from "./dashboard.ts";
import { SentRequests } from "./requests.ts";
import { createHandler } from "./server.ts";

const user = (text: string, more = {}) => ({
  role: "user",
  content: [{ type: "text", text, ...more }],
});
const body = (sub: boolean, messages: unknown[]) => ({
  model: "claude-opus-5-5",
  system: [
    { type: "text", text: `x-anthropic-billing-header: ${sub ? "cc_is_subagent=true;" : ""}` },
  ],
  tools: [{ name: "Bash", input_schema: { type: "object" } }],
  messages,
});

describe("a session's subagents", () => {
  it("are known by their errand, the same on each request", () => {
    const first = agentOf("anthropic", body(true, [user("List the files")]))!;
    const later = agentOf(
      "anthropic",
      body(true, [user("List the files", { cache_control: { type: "ephemeral" } }), user("more")]),
    );
    expect(first.name).toBe("List the files");
    expect(later).toEqual(first);
    expect(agentOf("anthropic", body(true, [user("Find the tests")]))!.id).not.toBe(first.id);
    expect(agentOf("anthropic", body(true, []))!.name).toBe("Subagent");
  });

  it("tell two forks of one parent apart", () => {
    const fork = (task: string) =>
      agentOf("anthropic", body(true, [user("Fix it"), user(`<fork-boilerplate>${task}`)]))!;
    expect(fork("one").name).toBe("Fork");
    expect(fork("one").id).not.toBe(fork("two").id);
  });

  it("are not the session's own agent, nor anything without the header", () => {
    expect(agentOf("anthropic", body(false, [user("Fix it")]))).toBeUndefined();
    expect(agentOf("chat", body(true, [user("Fix it")]))).toBeUndefined();
    expect(agentOf(undefined, body(true, []))).toBeUndefined();
    expect(agentOf("anthropic", "text")).toBeUndefined();
  });

  it("leave the session its title, and are named in the request list", async () => {
    const reply = async () => Response.json({ type: "message", content: [] });
    const handler = createHandler(
      { anthropic: { upstream: "https://api.example.com" } },
      reply as unknown as typeof fetch,
    );
    const send = async (sub: boolean, text: string) =>
      (
        await handler(
          new Request("http://127.0.0.1/anthropic/v1/messages", {
            method: "POST",
            headers: { "content-type": "application/json", "x-claude-code-session-id": "s-agents" },
            body: JSON.stringify(body(sub, [user(text)])),
          }),
        )
      ).text();
    await send(false, "Fix the redirect");
    await send(true, "List the files");
    const get = async (path: string) =>
      (await handler(new Request(`http://127.0.0.1/dashboard/${path}`))).json();
    const { sessions } = (await get("activity")) as { sessions: { title: string }[] };
    expect(sessions.map((known) => known.title)).toEqual(["Fix the redirect"]);
    const { requests } = (await get("requests")) as { requests: { agent?: { name: string } }[] };
    expect(requests.map((sent) => sent.agent?.name)).toEqual(["List the files", undefined]);
  });

  it("never crowd the session's own conversation out of what is kept", () => {
    const kept = new SentRequests(2);
    const at = { route: "anthropic", endpoint: "/", session: "s1" };
    kept.record(at, '{"own":1}');
    for (let n = 0; n < 5; n++) kept.record({ ...at, agent: { id: "a", name: "A" } }, `{"n":${n}}`);
    expect(kept.list().requests.map((sent) => sent.agent?.id)).toEqual(["a", undefined]);
  });

  it("counts matches in English", () => {
    const source = /function plural[\s\S]*?\n\}/.exec(DASHBOARD_HTML)![0];
    const plural = new Function(`${source}; return plural;`)() as (n: number, w: string) => string;
    expect([plural(2, "match"), plural(1, "match"), plural(2, "leak")]).toEqual([
      "2 matches",
      "1 match",
      "2 leaks",
    ]);
  });
});
