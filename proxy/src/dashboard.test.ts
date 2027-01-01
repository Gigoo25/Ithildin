import { beforeAll, describe, expect, it } from "bun:test";
import { observeActivity, REPLY_TEXT, reportActivity } from "../engine/lib/activity.ts";
import { DASHBOARD_HTML, DASHBOARD_PATH } from "./dashboard.ts";
import { ENTRIES_MAX, around, EventLog, preview, SEEN_MAX, TALLIES_MAX } from "./events.ts";
import { BODY_BYTES_MAX } from "./requests.ts";
import { initEngine, redactRequest } from "./redact.ts";
import { createHandler, DEFAULT_ROUTES } from "./server.ts";

const EMAIL = "jane.doe@acme-corp.com";
const TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";
let standIn = "";

beforeAll(() => {
  initEngine();
  const body = redactRequest("anthropic", { messages: [{ role: "user", content: EMAIL }] })
    .body as { messages: Array<{ content: string }> };
  standIn = body.messages[0]!.content;
});

const EMAIL_PREVIEW = `${EMAIL.slice(0, 2)}…${EMAIL.slice(-1)} (${EMAIL.length})`;
// A stand-in for fetch: the handler only calls it.
const upstream = (reply: () => Response) => (async () => reply()) as unknown as typeof fetch;
const context = {
  route: "anthropic",
  endpoint: "/v1/messages",
  session: "0123456789abcdef",
  sessionName: "claude 1",
};

function masked(value: string, standIn: string, ruleId = "pii-email") {
  return { type: "masked", ruleId, category: "pii", value, standIn } as const;
}

describe("preview", () => {
  it("keeps the ends of a long value and the first character of a short one", () => {
    expect(preview(EMAIL)).toBe(EMAIL_PREVIEW);
    expect(preview("abcdefg")).toBe("a… (7)");
    expect(preview("abcdefgh")).toBe("ab…h (8)");
    expect(preview("é🙂")).toBe("é… (2)");
  });
});

describe("event log", () => {
  it("counts what the reply to a request shaping broke wrote to the cache", () => {
    const log = new EventLog();
    log.cacheBreak({ ...context, turn: 1 }, { at: "message 4", cause: "shaping" });
    log.cacheBreak({ ...context, turn: 2 }, { at: "message 6", cause: "agent" });
    log.usage({ input: 1, cacheRead: 5, cacheWrite: 300, output: 1 }, { ...context, turn: 1 });
    log.usage({ input: 1, cacheRead: 5, cacheWrite: 70, output: 1 }, { ...context, turn: 2 });
    // The turn is counted once: a second usage for it adds nothing.
    log.usage({ input: 1, cacheRead: 5, cacheWrite: 9, output: 1 }, { ...context, turn: 1 });
    const { tallies, stats } = log.snapshot(0);
    expect(stats.usageCacheWriteShaping).toBe(300);
    expect(Object.values(tallies)[0]!.usageCacheWriteShaping).toBe(300);
  });

  it("tallies shaping, usage and breaks per session, and drops the oldest past the cap", () => {
    const log = new EventLog();
    const shaped = { masked: 3, compacted: 1, deduped: 2, savedChars: 900, savedCost: 22 };
    log.request(context, 5, 0, shaped);
    log.request({ ...context, session: undefined }, 5, 0, shaped);
    log.usage({ input: 10, cacheRead: 80, cacheWrite: 10, output: 5 }, context);
    log.usage({ input: 1, cacheRead: 1, cacheWrite: 1, output: 1 });
    log.cacheBreak(context, { at: "message 4", cause: "agent" });
    log.cacheBreak(context, { at: "message 9", cause: "shaping" });
    log.cacheBreak(context, { at: "system", cause: "redaction" });
    const { tallies, stats } = log.snapshot(0);
    expect(Object.keys(tallies)).toEqual(["01234567"]);
    expect(tallies["01234567"]).toEqual({
      shapedMasked: 3,
      shapedCompacted: 1,
      shapedDeduped: 2,
      shapedSavedChars: 900,
      shapedSavedCost: 22,
      shapedSavedCostUnpruned: 0,
      usageInput: 10,
      usageCacheRead: 80,
      usageCacheWrite: 10,
      usageOutput: 5,
      cacheBreaksAgent: 1,
      cacheBreaksRedaction: 1,
      cacheBreaksShaping: 1,
      usageCacheWriteShaping: 0,
    });
    expect(stats.cacheBreaksRedaction).toBe(1);
    expect(stats.shapedMasked).toBe(6);
    expect(stats.usageInput).toBe(11);
    for (let n = 0; n <= TALLIES_MAX; n++)
      log.request({ ...context, session: String(n).padStart(8, "x") }, 1, 0);
    const kept = Object.keys(log.snapshot(0).tallies);
    expect(kept).toHaveLength(TALLIES_MAX);
    expect(kept).not.toContain("01234567");
  });

  it("records a value once, and counts the repeats", () => {
    let time = 1000;
    const log = new EventLog(() => time++);
    expect(log.record(context, masked(EMAIL, "ana@corp.com"))).toBe(true);
    expect(log.record(context, masked(EMAIL, "ana@corp.com"))).toBe(false);
    const { entries, stats } = log.snapshot(0);
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({
      id: 1,
      type: "masked",
      kind: "email",
      standIn: "ana@corp.com",
      session: "01234567",
      sessionName: "claude 1",
      route: "anthropic",
      endpoint: "/v1/messages",
    });
    expect(JSON.stringify(entries)).not.toContain(EMAIL);
    expect(stats).toMatchObject({ replacements: 2, distinct: 1, kinds: { email: 1 } });
    expect(entries[0]!.preview).toBe(EMAIL_PREVIEW);
  });

  it("names a secret by its rule, not its category", () => {
    const log = new EventLog();
    const event = { ...masked(TOKEN, "ghp_x", "github-pat"), category: "secret" } as const;
    log.record(context, event);
    const [entry] = log.snapshot(0).entries;
    expect(entry).toMatchObject({ kind: "secret", rule: "github-pat" });
    expect(JSON.stringify(entry)).not.toContain(TOKEN);
  });

  it("tells reply text from a tool call, and counts guard blocks", () => {
    const log = new EventLog();
    const swap = {
      type: "swapped" as const,
      ruleId: "pii-swapback-host",
      value: "db.corp",
      standIn: "x.y",
    };
    log.record(context, { ...swap, tool: REPLY_TEXT });
    log.record(context, { ...swap, tool: "bash" });
    log.record(context, { type: "blocked", notice: "Not run: git reset --hard" });
    const { entries, stats } = log.snapshot(0);
    expect(entries.map((entry) => entry.where ?? entry.text)).toEqual([
      "reply text",
      "bash",
      "Not run: git reset --hard",
    ]);
    expect(entries[0]).toMatchObject({ kind: "host", standIn: "x.y", preview: "d… (7)" });
    expect(stats).toMatchObject({ swappedText: 1, swappedCalls: 1, blocked: 1 });
  });

  it("totals requests, scan time and refusals", () => {
    const log = new EventLog();
    log.request(context, 10, 2);
    log.request({ route: "openai-codex", endpoint: "/responses", session: undefined }, 30, 0);
    log.refused(502, "upstream redirected");
    const { entries, stats } = log.snapshot(0);
    expect(stats).toMatchObject({
      requests: 2,
      routes: { anthropic: 1, "openai-codex": 1 },
      scanMsTotal: 40,
      scanMsMax: 30,
      refused: 1,
    });
    expect(entries[1]).not.toHaveProperty("session");
    expect(entries[1]).toMatchObject({ route: "openai-codex", endpoint: "/responses" });
    expect(entries[2]).toMatchObject({ type: "refused", status: 502, route: "" });
    expect(entries[2]).not.toHaveProperty("endpoint");
  });

  it("returns only what came after `since`", () => {
    const log = new EventLog();
    log.request(context, 1, 0);
    log.request(context, 2, 0);
    const second = log.snapshot(1);
    expect(second.entries.map((entry) => entry.id)).toEqual([2]);
    expect(log.snapshot(second.next).entries).toEqual([]);
  });

  it("bounds the entries and the stand-ins it remembers", () => {
    const log = new EventLog();
    for (let index = 0; index < SEEN_MAX + 5; index++)
      log.record(context, masked(`value-${index}`, `stand-${index}`));
    for (let index = 0; index < ENTRIES_MAX; index++) log.request(context, 1, 0);
    const { entries, stats } = log.snapshot(0);
    expect(entries).toHaveLength(ENTRIES_MAX);
    expect(stats.distinct).toBe(SEEN_MAX + 5);
    // The oldest stand-in was forgotten, so it logs again; a recent one does not.
    expect(log.record(context, masked("value-0", "stand-0"))).toBe(true);
    expect(log.record(context, masked("value-1004", "stand-1004"))).toBe(false);
  });
});

describe("activity observer", () => {
  const blocked = { type: "blocked", notice: "Not run" } as const;

  it("reports to the innermost observer, and to the outer one after the inner throws", () => {
    reportActivity(blocked);
    const outer: string[] = [];
    const inner: string[] = [];
    observeActivity(
      (event) => outer.push(event.type),
      () => {
        expect(() =>
          observeActivity(
            (event) => inner.push(event.type),
            () => {
              reportActivity(blocked);
              throw new Error("scan failed");
            },
          ),
        ).toThrow("scan failed");
        reportActivity(blocked);
      },
    );
    expect(inner).toEqual(["blocked"]);
    expect(outer).toEqual(["blocked"]);
  });
});

describe("dashboard", () => {
  const dashboard = (path: string, host = "127.0.0.1") => new Request(`http://${host}${path}`);
  const messages = (content: string) => ({
    messages: [
      { role: "user", content },
      { role: "assistant", content: "ok" },
      { role: "user", content: "again" },
    ],
  });
  const send = (handler: ReturnType<typeof createHandler>, body: unknown) =>
    handler(
      new Request("http://127.0.0.1/anthropic/v1/messages", {
        method: "POST",
        headers: { "content-type": "application/json", "x-ithildin-session": "abcdef123456" },
        body: JSON.stringify(body),
      }),
    );
  const activity = async (handler: ReturnType<typeof createHandler>, query = "") =>
    (await handler(dashboard(`/dashboard/activity${query}`))).json() as Promise<{
      entries: Array<Record<string, unknown>>;
      next: number;
      stats: Record<string, unknown>;
    }>;

  it("leaves opencode's requests out of the estimate it counts", async () => {
    // An old result big enough to be stubbed, with twenty turns after it.
    const output = Array.from({ length: 7_000 }, (_, i) => `line ${i} of output`).join("\n");
    const list: unknown[] = [
      { role: "user", content: "go" },
      { role: "assistant", content: [{ type: "tool_use", id: "t1", name: "Bash", input: {} }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: "t1", content: output }] },
    ];
    for (let i = 0; i < 20; i++)
      list.push({ role: "user", content: `do ${i}` }, { role: "assistant", content: "ok" });
    const handler = createHandler(
      DEFAULT_ROUTES,
      upstream(() => Response.json({ content: [] })),
    );
    const post = (path: string) =>
      handler(
        new Request(`http://127.0.0.1/${path}`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-ithildin-session": "abcdef123456" },
          body: JSON.stringify({ model: "m", messages: list }),
        }),
      );
    await post("anthropic/v1/messages");
    const once = (await activity(handler)).stats;
    expect(once.shapedSavedCost).not.toBe(0);
    expect(once.shapedSavedCostUnpruned).toBe(0);
    await post("opencode-go/v1/messages");
    const twice = (await activity(handler)).stats;
    expect(twice.shapedSavedCostUnpruned).toBe(
      (twice.shapedSavedCost as number) - (once.shapedSavedCost as number),
    );
    expect(twice.shapedSavedCostUnpruned).not.toBe(0);
  });

  it("shows what a request masked, without the real value", async () => {
    const handler = createHandler(
      DEFAULT_ROUTES,
      upstream(() => Response.json({ content: [] })),
    );
    await send(handler, messages(`write to ${EMAIL} with ${TOKEN}`));
    const data = await activity(handler);
    expect(JSON.stringify(data)).not.toContain(EMAIL);
    expect(JSON.stringify(data)).not.toContain(TOKEN);
    const kinds = data.entries.filter((entry) => entry.type === "masked").map((e) => e.kind);
    expect(kinds).toEqual(expect.arrayContaining(["email", "secret"]));
    expect(data.entries.at(-1)).toMatchObject({
      type: "request",
      route: "anthropic",
      endpoint: "/v1/messages",
    });
    expect(data.entries.at(-1)!.count).toBeGreaterThanOrEqual(2);
    expect(data.stats).toMatchObject({ requests: 1 });
    const again = await activity(handler, `?since=${data.next}`);
    expect(again.entries).toEqual([]);
  });

  it("shows the text around a masked value as it was sent, never the real value", async () => {
    const handler = createHandler(
      DEFAULT_ROUTES,
      upstream(() => Response.json({ content: [] })),
    );
    await send(handler, messages(`write to ${EMAIL} about the invoice`));
    const masked = (await activity(handler)).entries.find((entry) => entry.type === "masked")!;
    expect(masked.parts).toEqual([
      { text: "write to " },
      { text: masked.standIn, mark: "this" },
      { text: " about the invoice" },
    ]);
    expect(JSON.stringify(masked)).not.toContain(EMAIL);
  });

  it("cuts the context at the message, and marks text that goes on", () => {
    const sent = JSON.stringify({
      messages: [
        { role: "user", content: "first" },
        { role: "user", content: `${"a".repeat(150)} STANDIN ${"b".repeat(150)}\nsaid "hi"` },
        { role: "user", content: "last" },
      ],
    });
    const found = around(sent, "STANDIN").parts!;
    expect(found.map((part) => part.text)).toEqual([
      "…",
      `${"a".repeat(99)} `,
      "STANDIN",
      ` ${"b".repeat(99)}`,
      "…",
    ]);
    expect(found[2]!.mark).toBe("this");
    const short = around(sent.replace(/b{150}/, "b"), "STANDIN").parts!;
    expect(short.at(-1)!.text).toBe(' b\nsaid "hi"');
    expect(around(sent, "absent")).toEqual({});
    expect(around(undefined, "STANDIN")).toEqual({});
  });

  it("marks the request's other stand-ins in the message, the longer one first", () => {
    const sent = JSON.stringify({ content: "write Ann Lee at ann@x.io, or Ann Lee Jr" });
    expect(around(sent, "ann@x.io", ["Ann Lee", "Ann Lee Jr", ""]).parts).toEqual([
      { text: "write " },
      { text: "Ann Lee", mark: "other" },
      { text: " at " },
      { text: "ann@x.io", mark: "this" },
      { text: ", or " },
      { text: "Ann Lee Jr", mark: "other" },
    ]);
  });

  it("finds a stand-in where it stands whole, not inside a word", () => {
    const sent = JSON.stringify({
      system: "the qzxrounding code qzxfaces",
      messages: [{ role: "user", content: "line\nqzx ab and abcess, then qzx." }],
    });
    expect(around(sent, "qzx", ["ab"]).parts).toEqual([
      { text: "line\n" },
      { text: "qzx", mark: "this" },
      { text: " " },
      { text: "ab", mark: "other" },
      { text: " and abcess, then qzx." },
    ]);
    // Escapes as sent: a letter, a dash, and a backslash before a plain "n".
    expect(around('{"content":"\\u00e9qzx, only"}', "qzx")).toEqual({});
    expect(around('{"content":"\\u2014qzx"}', "qzx").parts?.[1]).toEqual({
      text: "qzx",
      mark: "this",
    });
    expect(around('{"content":"a\\\\nqzx"}', "qzx")).toEqual({});
    expect(around(JSON.stringify({ content: "qzxfaces" }), "qzx")).toEqual({});
  });

  it("marks short stand-ins too, and stays quick with thousands in a request", () => {
    const sent = JSON.stringify({ content: "ab and abc at ann@x.io" });
    expect(around(sent, "ann@x.io", ["ab", "abc", "ab"]).parts).toEqual([
      { text: "ab", mark: "other" },
      { text: " and " },
      { text: "abc", mark: "other" },
      { text: " at " },
      { text: "ann@x.io", mark: "this" },
    ]);
    // Every value in a large request gets its own window: this took minutes
    // when each window was searched for every stand-in.
    const many = Array.from({ length: 5000 }, (_, n) => `user${n}@corp.example`);
    const body = JSON.stringify({ content: many.join(" ") });
    const started = performance.now();
    for (const standIn of many) around(body, standIn, many);
    expect(performance.now() - started).toBeLessThan(5000);
    expect(around(body, many[1]!, many).parts!.filter((part) => part.mark === "other")).not.toEqual(
      [],
    );
  });

  it("names each session by its agent, in the feed and the sent requests", async () => {
    const handler = createHandler(
      DEFAULT_ROUTES,
      upstream(() => Response.json({ content: [] })),
    );
    const as = (headers: Record<string, string>) =>
      handler(
        new Request("http://127.0.0.1/anthropic/v1/messages", {
          method: "POST",
          headers: { "content-type": "application/json", ...headers },
          body: JSON.stringify(messages(`mail ${EMAIL}`)),
        }),
      );
    await as({ "x-claude-code-session-id": "aaaaaaaa1111" });
    await as({ "x-claude-code-session-id": "bbbbbbbb2222" });
    await as({ "x-opencode-session": "cccccccc3333" });
    await as({ "x-opencode-session": "dddddddd4444", "x-opencode-client": "pi" });
    await as({ "x-claude-code-session-id": "aaaaaaaa1111" });
    const seen = (await activity(handler)).entries
      .filter((entry) => entry.type === "request")
      .map((entry) => [entry.session, entry.sessionName]);
    expect(seen).toEqual([
      ["aaaaaaaa", "claude 1"],
      ["bbbbbbbb", "claude 2"],
      ["cccccccc", "opencode 1"],
      ["dddddddd", "pi 1"],
      ["aaaaaaaa", "claude 1"],
    ]);
    const list = (await (await handler(dashboard("/dashboard/requests"))).json()) as {
      requests: Array<{ sessionName?: string }>;
    };
    expect(list.requests.map((sent) => sent.sessionName)).toEqual([
      "claude 1",
      "pi 1",
      "opencode 1",
      "claude 2",
      "claude 1",
    ]);
  });

  it("ties a request's events and its kept text together by its turn", async () => {
    const handler = createHandler(
      DEFAULT_ROUTES,
      upstream(() => Response.json({ content: [{ type: "text", text: `mail ${standIn}` }] })),
    );
    await send(handler, messages(`mail ${EMAIL}`));
    await send(handler, messages("hi"));
    const turns = (await activity(handler)).entries.map((entry) => [entry.type, entry.turn]);
    expect(turns).toEqual(
      expect.arrayContaining([
        ["masked", 1],
        ["request", 1],
        ["request", 2],
      ]),
    );
    expect(turns).toContainEqual(["swapped", 2]);
    const list = (await (await handler(dashboard("/dashboard/requests"))).json()) as {
      requests: Array<{ turn?: number }>;
    };
    expect(list.requests.map((sent) => sent.turn)).toEqual([2, 1]);
  });

  it("serves every value a kept request masked, once each, past the feed's reach", async () => {
    const handler = createHandler(
      DEFAULT_ROUTES,
      upstream(() => Response.json({ content: [] })),
    );
    await send(handler, messages(`mail ${EMAIL} and again ${EMAIL}`));
    const masked = await handler(dashboard("/dashboard/request?masked&id=1"));
    const values = (await masked.json()) as Array<Record<string, string>>;
    expect(values).toEqual([
      { standIn, kind: "email", rule: expect.any(String), preview: expect.any(String) },
    ]);
    expect(values[0]!.preview).not.toBe(EMAIL);
    expect((await handler(dashboard("/dashboard/request?masked&id=9"))).status).toBe(404);
  });

  it("names the masked parts of a text, for the chat that masked them only", async () => {
    const handler = createHandler(
      DEFAULT_ROUTES,
      upstream(() => Response.json({ content: [] })),
    );
    // Only a request with tools is the chat itself.
    await send(handler, { ...messages(`mail ${EMAIL}`), tools: [{ name: "Bash" }] });
    const ask = (body: unknown, headers: Record<string, string> = {}) =>
      handler(
        new Request("http://127.0.0.1/dashboard/marks", {
          method: "POST",
          headers,
          body: typeof body === "string" ? body : JSON.stringify(body),
        }),
      );
    const parts = async (session: string, ...texts: string[]) =>
      ((await (await ask({ session, texts })).json()) as { parts: string[] }).parts;
    const own = "abcdef123456";
    expect(await parts(own, `Wrote to ${EMAIL}.`, `and ${EMAIL} again`)).toEqual([EMAIL]);
    expect(await parts(own, EMAIL.toUpperCase(), standIn)).toEqual([EMAIL.toUpperCase(), standIn]);
    expect(await parts(own, `x${EMAIL}`, "nothing here")).toEqual([]);
    expect(await parts("ffffff123456", EMAIL)).toEqual([]);
    expect((await ask("{")).status).toBe(400);
    expect((await ask("null")).status).toBe(400);
    expect((await ask({ session: own })).status).toBe(400);
    expect((await ask({ session: own, texts: [] }, { origin: "http://evil.test" })).status).toBe(
      403,
    );
    expect((await handler(dashboard("/dashboard/marks"))).status).toBe(405);
  });

  it("shows the endpoint as the upstream gets it, with a value in the path masked", async () => {
    const handler = createHandler(
      DEFAULT_ROUTES,
      upstream(() => Response.json({ content: [] })),
    );
    await handler(
      new Request(`http://127.0.0.1/anthropic/${EMAIL}/v1/messages`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(messages("hi")),
      }),
    );
    const { entries } = await activity(handler);
    const request = entries.find((entry) => entry.type === "request")!;
    expect(String(request.endpoint)).toMatch(/\/v1\/messages$/);
    expect(JSON.stringify(entries)).not.toContain(EMAIL);
  });

  it("shows a stand-in the model wrote being swapped back in a JSON reply", async () => {
    const handler = createHandler(
      DEFAULT_ROUTES,
      upstream(() => Response.json({ content: [{ type: "text", text: `mail ${standIn}` }] })),
    );
    const reply = await send(handler, messages("hi"));
    expect(JSON.stringify(await reply.json())).toContain(EMAIL);
    const data = await activity(handler);
    const swap = data.entries.find((entry) => entry.type === "swapped")!;
    expect(swap).toMatchObject({ kind: "email", standIn, where: "reply text" });
    expect(JSON.stringify(data)).not.toContain(EMAIL);
    expect(data.stats).toMatchObject({ swappedText: 1 });
  });

  it("shows a swap in a streamed reply and a guard blocking a call", async () => {
    const event = (data: unknown) => `data: ${JSON.stringify(data)}\n\n`;
    const stream = [
      event({ type: "content_block_start", index: 0, content_block: { type: "text", text: "" } }),
      event({
        type: "content_block_delta",
        index: 0,
        delta: { type: "text_delta", text: `mail ${standIn}\n` },
      }),
      event({ type: "content_block_stop", index: 0 }),
      event({
        type: "content_block_start",
        index: 1,
        content_block: { type: "tool_use", id: "toolu_9", name: "bash", input: {} },
      }),
      event({
        type: "content_block_delta",
        index: 1,
        delta: { type: "input_json_delta", partial_json: '{"command": "rm -rf .git"}' },
      }),
      event({ type: "content_block_stop", index: 1 }),
    ].join("");
    const handler = createHandler(
      DEFAULT_ROUTES,
      upstream(() => new Response(stream, { headers: { "content-type": "text/event-stream" } })),
    );
    await (await send(handler, { ...messages("hi"), stream: true })).text();
    const data = await activity(handler);
    expect(data.entries.map((entry) => entry.type)).toEqual(
      expect.arrayContaining(["swapped", "blocked"]),
    );
    expect(data.stats).toMatchObject({ swappedText: 1, blocked: 1 });
  });

  it("logs a refusal and keeps its marker off the response", async () => {
    const handler = createHandler(
      DEFAULT_ROUTES,
      upstream(() => Response.json({})),
    );
    const response = await handler(
      new Request("http://127.0.0.1/anthropic/v1/messages", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{not json",
      }),
    );
    expect(response.status).toBe(400);
    expect(response.headers.get("x-ithildin-refused")).toBeNull();
    const data = await activity(handler);
    expect(data.entries[0]).toMatchObject({ type: "refused", status: 400 });
    expect(data.stats).toMatchObject({ refused: 1 });
  });

  it("serves the page with a policy that allows no outside content", async () => {
    const handler = createHandler(
      DEFAULT_ROUTES,
      upstream(() => Response.json({})),
    );
    const response = await handler(dashboard("/dashboard"));
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/html");
    expect(response.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(response.headers.get("content-security-policy")).toContain("img-src data:");
    expect(await response.text()).toBe(DASHBOARD_HTML);
    expect(DASHBOARD_HTML).not.toContain("innerHTML");
  });

  it("ships a script that parses", () => {
    const script = DASHBOARD_HTML.split("<script>")[1]!.split("</script>")[0]!;
    expect(() => new Function(script)).not.toThrow();
  });

  it("runs: picks the latest session, names it, and lays out its conversation", async () => {
    const script = DASHBOARD_HTML.split("<script>")[1]!.split("</script>")[0]!;
    type Fake = Record<string, unknown> & { children: Fake[]; textContent: string };
    const fake = (): Fake => {
      const node: Fake = {
        children: [],
        textContent: "",
        value: "",
        dataset: {},
        style: { setProperty() {} },
        classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
        append: (...kids: Fake[]) => node.children.push(...kids),
        prepend: (...kids: Fake[]) => node.children.unshift(...kids),
        appendChild: (kid: Fake) => (node.children.push(kid), kid),
        replaceChildren: (...kids: Fake[]) => (node.children = kids),
        addEventListener: (type: string, listener: () => void) => {
          node["on" + type] = listener;
        },
        setAttribute() {},
        querySelector: () => null,
        querySelectorAll: () => [],
        closest: () => null,
        scrollIntoView() {},
        scrollTop: 0,
        scrollHeight: 0,
      };
      Object.defineProperty(node, "firstChild", { get: () => node.children[0] });
      Object.defineProperty(node, "parentElement", { get: () => byId("main") });
      return node;
    };
    const nodes = new Map<string, Fake>();
    const byId = (id: string) => nodes.get(id) ?? nodes.set(id, fake()).get(id)!;
    const sent = JSON.stringify({
      tools: [{ name: "Bash" }],
      messages: [
        { role: "user", content: "first ask" },
        { role: "assistant", content: [{ type: "tool_use", id: "t", name: "Bash", input: {} }] },
        { role: "user", content: [{ type: "tool_result", tool_use_id: "t", content: "ok" }] },
        { role: "system", content: "<total_tokens>900 left</total_tokens>" },
        { role: "assistant", content: "done" },
        { role: "system", content: "<total_tokens>850 left</total_tokens>" },
        {
          role: "user",
          content: [
            { type: "text", text: "<system-reminder>ignore</system-reminder>" },
            { type: "text", text: "second ask" },
          ],
        },
      ],
    });
    const answers: Record<string, unknown> = {
      "/dashboard/activity?since=0": {
        entries: [{ id: 1, time: 1, type: "request", route: "anthropic", session: "s1", turn: 1 }],
        next: 1,
        stats: {
          leaked: 0,
          kinds: {},
          routes: { anthropic: 1 },
          requests: 1,
          startedAt: Date.now() - 60000,
          scanMsTotal: 5,
          scanMsMax: 9,
          replacements: 2,
          distinct: 1,
          swappedText: 0,
          swappedCalls: 0,
          shapedMasked: 91,
          shapedCompacted: 0,
          shapedDeduped: 2,
          shapedSavedChars: 355276,
          shapedSavedCost: 8882.4,
          usageReplies: 1,
          usageInput: 1000,
          usageCacheRead: 8000,
          usageCacheWrite: 1000,
          usageOutput: 420,
          cacheBreaksAgent: 1,
          cacheBreaksShaping: 0,
          lastBreak: "system in claude 1 (agent)",
          blocked: 0,
          refused: 0,
        },
        watch: { known: 0, terms: 0, action: "flag" },
        sessions: [{ id: "s1", name: "claude 1", title: "Fix the login" }],
      },
      "/dashboard/requests": {
        enabled: true,
        keep: 20,
        requests: [{ id: 7, session: "s1", main: true, time: 1, turn: 1 }],
      },
      "/dashboard/request?id=7": sent,
      "/dashboard/request?reply&id=7": {
        parts: [{ kind: "thinking", text: "Pondering the ask" }],
        done: false,
      },
    };
    const fetch = async (url: string) => {
      const answer = answers[url];
      return {
        ok: answer !== undefined,
        json: async () => answer,
        text: async () => answer,
      };
    };
    const document = {
      getElementById: byId,
      createElement: () => fake(),
      querySelectorAll: () => [],
    };
    const kept = new Map<string, string>();
    const storage = {
      getItem: () => null,
      setItem: (key: string, value: string) => kept.set(key, value),
    };
    const intervals: (() => Promise<void>)[] = [];
    const window: { getSelection?: () => unknown } = {};
    new Function("document", "fetch", "localStorage", "window", "setInterval", script)(
      document,
      fetch,
      storage,
      window,
      (run: () => Promise<void>) => intervals.push(run),
    );
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(byId("state").textContent).toBe("proxy up");
    expect(byId("session_title").textContent).toBe("Fix the login");
    // Newest turn first, and only it open.
    const shown = byId("viewer").children;
    const heads = shown.map((turn) => turn.children[0]!.children.map((part) => part.textContent));
    expect(heads).toEqual([
      ["Turn 2", "second ask", "latest", ""],
      ["Turn 1", "first ask", "1 tool call \u00b7 1 repeated note hidden", ""],
      ["Before the first prompt", "", ""],
    ]);
    expect(shown.map((turn) => turn.open)).toEqual([true, false, false]);
    // The reply so far tops the turn it is the agent's answer to.
    const box = shown[0]!.children[1]!;
    expect(box.children.map((step) => step.className)).toEqual(["writing", "step meta"]);
    const thought = box.children[1]!;
    expect(thought.children[0]!.children.map((part) => part.textContent)).toEqual([
      "agent",
      "Thinking \u00b7 live",
    ]);
    // More of it is drawn in its own box, the rest of the page left as it was.
    box.getBoundingClientRect = () => ({ top: 0, bottom: 0 });
    byId("viewer").getBoundingClientRect = () => ({ top: 0, bottom: 0 });
    answers["/dashboard/request?reply&id=7"] = {
      parts: [
        { kind: "thinking", text: "Pondering the ask" },
        { kind: "text", text: "Here it is" },
        { kind: "tool", name: "Bash", text: '{"command":"ls' },
      ],
      done: false,
    };
    await intervals[1]!();
    await new Promise((resolve) => setTimeout(resolve, 5));
    expect(byId("viewer").children[0]).toBe(shown[0]!);
    expect(box.children.map((step) => step.className)).toEqual([
      "writing",
      "step call",
      "step reply",
      "step meta",
    ]);
    // Inside a turn too: the reply, above the call, above the prompt; the
    // harness's token count once, not after every step.
    expect(shown[1]!.children.slice(1).map((step) => step.className)).toEqual([
      "step reply",
      "step meta",
      "step call",
      "step prompt",
    ]);
    // Each says who spoke in a word; a call's line starts with its tool.
    const label = (step: Fake) => (step.className === "step call" ? step.children[0]! : step);
    const steps = shown[1]!.children.slice(1).filter((step) => step.className !== "step meta");
    expect(steps.map((step) => label(step).children[0]!.textContent)).toEqual([
      "Agent",
      "Bash",
      "You",
    ]);
    // A fold the reader opened stays open across the rebuild a new request makes.
    const toggle = (node: Fake, open: boolean) => {
      node.open = open;
      (node.ontoggle as () => void)();
    };
    toggle(shown[1]!, true);
    toggle(shown[1]!.children[3]!, true);
    toggle(shown[0]!, false);
    (byId("detail_search").oninput as () => void)();
    const again = byId("viewer").children;
    expect(again.map((turn) => turn.open)).toEqual([false, true, false]);
    expect(again[1]!.children[3]!.open).toBe(true);
    // Put back the way the page had it, the choice is forgotten.
    toggle(again[0]!, true);
    (byId("detail_search").oninput as () => void)();
    expect(byId("viewer").children.map((turn) => turn.open)).toEqual([true, true, false]);
    // The other way round it reads as it was said, turns and what is in them.
    (byId("order").onclick as () => void)();
    const said = byId("viewer").children;
    expect(said.map((turn) => turn.children[0]!.children[0]!.textContent)).toEqual([
      "Before the first prompt",
      "Turn 1",
      "Turn 2",
    ]);
    expect(said[1]!.children.slice(1).map((step) => step.className)).toEqual([
      "step prompt",
      "step call",
      "step meta",
      "step reply",
    ]);
    expect(kept.get("ithildin.order")).toBe("oldest");
    (byId("order").onclick as () => void)();
    expect(kept.get("ithildin.order")).toBe("newest");
    // The totals are three groups, each with its figures laid out in order.
    const read = (id: string) =>
      byId(id).children.flatMap((child: { textContent: string }) =>
        child.textContent ? [child.textContent] : [],
      );
    expect(read("num_traffic")).toEqual([
      "Scanned",
      "1",
      "Rate",
      "1.0 /min",
      "Busiest",
      "anthropic (1)",
      "Scan time",
      "5 ms avg, 9 max",
    ]);
    expect(read("num_masking")).toEqual([
      "Values masked",
      "2",
      "Distinct",
      "1",
      "Swapped back",
      "0",
    ]);
    expect(read("num_safety")).toEqual(["Leaks found", "none", "Held back", "0", "Refused", "0"]);
    // One request, 355276 characters saved by 91 stubbed results.
    expect(read("num_shaping")).toEqual([
      "Saved",
      "346.9 KiB",
      "Cost saved",
      "about 8,882 input tokens",
      "Per request",
      "346.9 KiB",
      "Stubbed",
      "91",
      "Compacted",
      "0",
      "Repeats",
      "2",
    ]);
    // 8000 of 10000 prompt tokens read from the cache, one break by the agent.
    expect(read("num_cache")).toEqual([
      "Read from cache",
      "80%",
      "Prompt tokens",
      "10,000 (1,000 written)",
      "Output tokens",
      "420",
      "Prefix breaks",
      "1 agent, 0 shaping",
      "Shaping rewrote",
      "0 tokens",
      "Last break",
      "system in claude 1 (agent)",
    ]);
    // A leak, clicked where it is named, leads to its flag, its turn opened.
    const leak = {
      id: 2,
      time: 2,
      type: "leaked",
      session: "s1",
      turn: 1,
      where: "messages[0].content",
      start: 0,
      length: 5,
      preview: "f\u2026 (5)",
    };
    answers["/dashboard/activity?since=1"] = {
      ...(answers["/dashboard/activity?since=0"] as object),
      entries: [leak],
      next: 2,
    };
    await intervals[0]!();
    const alert = byId("alerts").children[0]!;
    expect(alert.title).toBe("Go to the message it was found in");
    let reached: Fake | undefined;
    byId("viewer").querySelector = (selector: string) => {
      // No real marks in this fake DOM: it falls back to the flag.
      if (selector === 'mark[data-leak="2"]') return null;
      expect(selector).toBe('.flag[data-leak="2"]');
      const turn = byId("viewer").children.find((each) =>
        each.children.some((child) => child.className === "flag"),
      )!;
      const flag = turn.children.find((child) => child.className === "flag")!;
      flag.closest = () => turn;
      flag.scrollIntoView = () => (reached = flag);
      return flag;
    };
    await (byId("verdict").onclick as () => Promise<void>)();
    expect(reached!.textContent).toBe(
      "\u26a0 Leak: \u201cfirst\u201d \u00b7 A watched string, f\u2026 (5 characters), found " +
        "unmasked at messages[0].content (request sent anyway)",
    );
    const flagged = byId("viewer").children.find((turn) => turn.children.includes(reached!))!;
    expect(flagged.children[0]!.children[0]!.textContent).toBe("Turn 1");
    expect(flagged.open).toBe(true);
    reached = undefined;
    await (alert.onclick as () => Promise<void>)();
    expect(reached).toBeDefined();
    // A second alert keeps the head one line; the rest open on a click.
    const poll = async (entries: unknown[], next: number) => {
      answers[`/dashboard/activity?since=${next - 1}`] = {
        ...(answers["/dashboard/activity?since=0"] as object),
        entries,
        next,
      };
      await intervals[0]!();
    };
    await poll([{ ...leak, id: 3, time: 3 }], 3);
    expect(byId("alerts").children.length).toBe(1);
    const more = byId("alerts").children[0]!.children.at(-1)!;
    expect(more.textContent).toBe("1 more alert");
    (more.onclick as (event: { stopPropagation(): void }) => void)({ stopPropagation() {} });
    expect(byId("alerts").children.length).toBe(2);
    expect(byId("alerts").children[0]!.children.at(-1)!.textContent).toBe("fewer");
    // Under the pointer the sessions keep their places; off it, newest first.
    const order = () =>
      byId("sessions").children.map((row) => row.children[0]!.children[0]!.textContent);
    await poll([{ id: 4, time: 4, type: "request", route: "anthropic", session: "s2" }], 4);
    expect(order()).toEqual(["s2", "Fix the login"]);
    byId("sessions").matches = () => true;
    await poll([{ id: 5, time: 5, type: "request", route: "anthropic", session: "s1" }], 5);
    expect(order()).toEqual(["s2", "Fix the login"]);
    byId("sessions").matches = () => false;
    (byId("sessions").onmouseleave as () => void)();
    expect(order()).toEqual(["Fix the login", "s2"]);
    // With text selected in the conversation, a new request waits for the
    // selection to go before it rebuilds the view.
    answers["/dashboard/requests"] = {
      enabled: true,
      keep: 20,
      requests: [{ id: 8, session: "s1", main: true, time: 6000, turn: 2 }],
    };
    answers["/dashboard/request?id=8"] = sent;
    let selection = { isCollapsed: false, anchorNode: {} };
    window.getSelection = () => selection;
    byId("viewer").contains = () => true;
    const before = byId("view_note").textContent;
    await poll([{ id: 6, time: 6, type: "request", route: "anthropic", session: "s1" }], 6);
    expect(byId("view_note").textContent).toBe(before);
    selection = { isCollapsed: true, anchorNode: {} };
    await poll([], 7);
    expect(byId("view_note").textContent).not.toBe(before);
  });

  it("carries its own icon, so the browser never asks the proxy for /favicon.ico", () => {
    expect(DASHBOARD_HTML).toMatch(/<link id="icon" rel="icon" href="data:image\/svg\+xml,%3Csvg/);
  });

  it("has a verdict, sessions, a search, the request viewer, and alerts for a leak", () => {
    const ids = ["verdict", "sessions", "session_title", "alerts", "detail_search", "viewer"];
    for (const id of ids) expect(DASHBOARD_HTML).toContain(`id="${id}"`);
    expect(DASHBOARD_HTML).toContain("/dashboard/requests");
    expect(DASHBOARD_HTML).toContain("/dashboard/request?id=");
    expect(DASHBOARD_HTML).toContain("new Notification(");
    expect(DASHBOARD_HTML).toMatch(/const ICON_ALERT = "data:image\/svg\+xml,/);
    expect(DASHBOARD_HTML).toContain("ff6b5e");
  });

  it("sums up each session, and places its leaks on the message they are in", () => {
    const pick = (name: string) =>
      /function \w+[\s\S]*?\n\}/.exec(
        DASHBOARD_HTML.slice(DASHBOARD_HTML.indexOf(`function ${name}(`)),
      )![0];
    const feed = [
      {
        id: 3,
        type: "leaked",
        session: "s1",
        where: "messages[4].content",
        start: 6,
        length: 8,
        preview: "a\u2026lab (8)",
        time: 3,
      },
      { type: "swapped", session: "s1", standIn: "x", time: 2 },
      { type: "masked", session: "s1", standIn: "x", time: 1, sessionName: "claude 1" },
      { type: "refused", time: 4 },
      { type: "leaked", session: "s1", where: "path", time: 5 },
    ];
    const names = ["noteEntries", "leaksFor", "placeOf", "valueAt", "turns", "leakDetail"];
    const run = new Function(
      "feed",
      "body",
      `const OTHER = ''; const sessions = new Map(); ${names.map(pick).join(" ")}` +
        " function plural(n, word) { return n + ' ' + word + (n === 1 ? '' : 's'); }" +
        " noteEntries(feed);" +
        " return { sessions: [...sessions.values()], found: leaksFor('s1', body)," +
        " placeOf };",
    ) as (
      feed: unknown[],
      body: unknown,
    ) => {
      sessions: unknown[];
      found: { leaks: Map<number, Array<{ text: string }>>; wants: Array<{ text: string }> };
      placeOf: (entry: unknown, body: unknown) => { at: number; text?: string } | undefined;
    };
    const messages = [0, 1, 2, 3].map(() => ({ role: "user", content: "x" }));
    const body = { messages: [...messages, { role: "user", content: "about ACME-LAB now" }] };
    const { sessions, found, placeOf } = run(feed, body);
    expect(sessions).toEqual([
      { id: "s1", name: "s1", last: 5, masked: 1, swapped: 1, held: 0, leaked: 2 },
      { id: "", name: "Other traffic", last: 4, masked: 0, swapped: 0, held: 1, leaked: 0 },
    ]);
    // Read out of the body by its place, and marked red wherever it stands.
    expect([...found.leaks.keys()]).toEqual([4]);
    expect(found.leaks.get(4)![0]!.text).toBe("ACME-LAB");
    expect(found.wants.map((want) => want.text)).toEqual(["ACME-LAB"]);
    // A later body with something else there is not taken for it.
    const moved = { messages: [...messages, { role: "user", content: "about nothing at all" }] };
    expect(placeOf(feed[0], moved)).toBeUndefined();
    expect(placeOf(feed[0], { messages })).toBeUndefined();
    // A blocked call is found by its id, in whichever message holds it.
    const call = {
      role: "assistant",
      content: [{ type: "tool_use", id: "c1", name: "W", input: { a: 1 } }],
    };
    const blocked = { type: "blocked", call: "c1" };
    expect(placeOf(blocked, { messages: [...messages, call] })).toEqual({ at: 4 });
    expect(placeOf(blocked, { messages })).toBeUndefined();
    expect(placeOf({ type: "blocked" }, { messages })).toBeUndefined();
  });

  it("puts earlier turns' thinking before the rest of each turn, unless it is there", () => {
    const source = /function withEarlier[\s\S]*?\n\}/.exec(DASHBOARD_HTML)![0];
    const withEarlier = new Function(`${source}; return withEarlier;`)() as (
      items: Array<{ kind: string; at?: number; text?: string }>,
      found?: Array<{ at: number; text: string }>,
    ) => Array<{ kind: string; at?: number; text?: string }>;
    const items = [
      { kind: "tools" },
      { kind: "user", at: 0 },
      { kind: "tool_call", at: 1 },
      { kind: "thinking", at: 3, text: "sent back" },
      { kind: "assistant", at: 3 },
    ];
    expect(withEarlier(items, undefined)).toBe(items);
    expect(withEarlier(items, [])).toBe(items);
    const found = [
      { at: 1, text: "kept" },
      { at: 3, text: "not twice" },
      { at: 9, text: "gone" },
    ];
    expect(withEarlier(items, found).map((item) => item.text ?? item.kind)).toEqual([
      "tools",
      "user",
      "kept",
      "tool_call",
      "sent back",
      "assistant",
    ]);
  });

  it("puts the reply after the conversation, until it is over with nothing said", () => {
    const source = /function withReply[\s\S]*?\n\}/.exec(DASHBOARD_HTML)![0];
    type Item = { kind: string; at?: number; who?: string; reply?: unknown };
    const withReply = new Function(`${source}; return withReply;`)() as (
      items: Item[],
      reply?: { parts: unknown[]; done: boolean },
    ) => Item[];
    // The tools offered carry no place, so they do not decide the reply's.
    const items = [{ kind: "tools" }, { kind: "user", at: 0 }, { kind: "assistant", at: 3 }];
    const waiting = { parts: [], done: false };
    expect(withReply(items, undefined)).toBe(items);
    expect(withReply(items, { parts: [], done: true })).toBe(items);
    expect(withReply([], waiting)).toEqual([]);
    expect(withReply(items, waiting).at(-1)).toEqual({
      who: "assistant",
      kind: "live",
      at: 4,
      reply: waiting,
    });
    expect(withReply([{ kind: "tools" }], waiting).at(-1)).toMatchObject({ at: 0 });
  });

  it("lays out a request as a conversation in each format", () => {
    const source = /function turns[\s\S]*?\n\}/.exec(DASHBOARD_HTML)![0];
    const turns = new Function(`${source}; return turns;`)() as (
      body: unknown,
    ) => Array<{ who: string; kind: string; text: string; name?: unknown; id?: string }>;
    const brief = (body: unknown) =>
      turns(body).map((item) => [item.kind, item.name ?? "", item.text].join("|"));
    expect(
      brief({
        system: [{ type: "text", text: "be brief" }],
        tools: [{ name: "Bash" }, { name: "Read" }],
        messages: [
          { role: "user", content: "hi" },
          {
            role: "assistant",
            content: [
              { type: "thinking", thinking: "hm" },
              { type: "tool_use", id: "t", name: "Bash", input: { command: "ls" } },
            ],
          },
          {
            role: "user",
            content: [
              { type: "tool_result", tool_use_id: "t", content: [{ type: "text", text: "a" }] },
              { type: "image", source: {} },
            ],
          },
        ],
      }),
    ).toEqual([
      "tools|2|Bash, Read",
      "system||be brief",
      "user||hi",
      "thinking||hm",
      'tool_call|Bash|{\n "command": "ls"\n}',
      "tool_result||a",
      "media||[image]",
    ]);
    expect(
      brief({
        messages: [
          { role: "system", content: "sys" },
          {
            role: "assistant",
            content: null,
            tool_calls: [{ function: { name: "grep", arguments: '{"q":1}' } }],
          },
          { role: "tool", content: "found" },
        ],
      }),
    ).toEqual(["system||sys", 'tool_call|grep|{"q":1}', "tool_result||found"]);
    expect(
      brief({
        instructions: "codex",
        input: [
          { type: "message", role: "user", content: [{ type: "input_text", text: "go" }] },
          { type: "function_call", name: "shell", arguments: "{}" },
          { type: "function_call_output", output: "ok" },
        ],
      }),
    ).toEqual(["system||codex", "user||go", "tool_call|shell|{}", "tool_result||ok"]);
    expect(brief({ input: "plain" })).toEqual(["user||plain"]);
    // A call and its result share an id, so the page can show them together.
    const paired = turns({
      messages: [
        { role: "assistant", content: [{ type: "tool_use", id: "t1", name: "Bash", input: {} }] },
        { role: "user", content: [{ type: "tool_result", tool_use_id: "t1", content: "ok" }] },
      ],
    });
    expect(paired.map((item) => item.id)).toEqual(["t1", "t1"]);
  });

  it("lays out a Gemini request", () => {
    const source = /function turns[\s\S]*?\n\}/.exec(DASHBOARD_HTML)![0];
    const turns = new Function(`${source}; return turns;`)() as (
      body: unknown,
    ) => Array<{ kind: string; text: string; name?: unknown; at: number; id?: string }>;
    const brief = (body: unknown) =>
      turns(body).map((item) => [item.kind, item.name ?? "", item.text].join("|"));
    const request = {
      systemInstruction: { parts: [{ text: "be brief" }] },
      contents: [
        { parts: [{ text: "read the notes" }, { inlineData: { mimeType: "image/png" } }] },
        {
          role: "model",
          parts: [
            { text: "hm", thought: true },
            { text: "reading" },
            { functionCall: { id: "c1", name: "read", args: { path: "a" } } },
            { executableCode: { code: "1+1" } },
            { codeExecutionResult: { output: "2" } },
          ],
        },
        {
          role: "function",
          parts: [
            { functionResponse: { id: "c1", name: "read", response: { content: "x" } } },
            { file_data: { file_uri: "u" } },
            { videoMetadata: {} },
          ],
        },
      ],
      tools: [
        { functionDeclarations: [{ name: "read" }, { name: "write" }] },
        { function_declarations: [{ name: "grep" }] },
        { googleSearch: {} },
      ],
    };
    const shown = [
      "tools|4|read, write, grep, googleSearch",
      "system||be brief",
      "user||read the notes",
      "media||[image/png]",
      "thinking||hm",
      "assistant||reading",
      'tool_call|read|{\n "path": "a"\n}',
      "tool_call|code|1+1",
      "tool_result|code|2",
      'tool_result|read|{\n "content": "x"\n}',
      "media||[media]",
      'other||{\n "videoMetadata": {}\n}',
    ];
    expect(brief(request)).toEqual(shown);
    // A turn keeps its place in `contents`, and a call and result their id.
    const items = turns(request).slice(1);
    expect(items.map((item) => item.at)).toEqual([-1, 0, 0, 1, 1, 1, 1, 1, 2, 2, 2]);
    expect(items.flatMap((item) => (item.id ? [item.id] : []))).toEqual(["c1", "c1"]);
    expect(brief({ system_instruction: "be brief", contents: [] })).toEqual(["system||be brief"]);
    // Without ids, calls and results pair by name, in order.
    const call = { functionCall: { name: "read" } };
    const result = { functionResponse: { name: "read", response: {} } };
    const unnamed = turns({
      contents: [
        { role: "model", parts: [call, call] },
        { role: "user", parts: [result, result] },
      ],
    });
    const ids = ["gemini:read#0", "gemini:read#1"];
    expect(unnamed.map((item) => item.id)).toEqual([...ids, ...ids]);
  });

  it("places a Gemini leak on its turn, and counts its conversation as shown", () => {
    const pick = (name: string) =>
      new RegExp(`function ${name}\\([\\s\\S]*?\\n\\}`).exec(DASHBOARD_HTML)![0];
    const fields = /const SHOWN_FIELDS = [\s\S]*?;/.exec(DASHBOARD_HTML)![0];
    const picked = ["placeOf", "valueAt", "outside"].map(pick).join(" ");
    const { placeOf, outside } = new Function(
      `${fields} const standInsIn = () => [1]; ${picked}` + " return { placeOf, outside };",
    )() as {
      placeOf: (entry: unknown, body: unknown) => unknown;
      outside: (body: unknown, wants: unknown[]) => Array<{ field: string }>;
    };
    const body = { contents: [{ parts: [] }, { parts: [{ text: "ACME" }] }] };
    const leak = { type: "leaked", where: "contents[1].parts[0].text" };
    expect(placeOf(leak, body)).toEqual({ at: 1, text: "" });
    const request = { ...body, systemInstruction: "a", system_instruction: "b", metadata: "c" };
    expect(outside(request, []).map((each) => each.field)).toEqual(["metadata"]);
  });

  it("labels a harness block by who it came from, headed by what it holds", () => {
    const grab = (name: string) =>
      new RegExp(`function ${name}[\\s\\S]*?\\n\\}`).exec(DASHBOARD_HTML)![0];
    const { speaker, wrapped } = new Function(
      `${grab("oneLine")}; ${grab("speaker")}; ${grab("wrapped")}; return { speaker, wrapped };`,
    )() as { speaker: (tag: string) => string; wrapped: (tag: string, text: string) => string };
    expect(["bash-input", "command-name", "bash-stdout", "system-reminder"].map(speaker)).toEqual([
      "you",
      "you",
      "shell",
      "harness",
    ]);
    expect(wrapped("bash-input", "<bash-input> bun seed.ts</bash-input>")).toBe(
      "bash-input  bun seed.ts",
    );
    expect(wrapped("bash-stderr", "<bash-stderr></bash-stderr>")).toBe("bash-stderr");
  });

  it("says what a stand-in is in words, with the real value's shape and its rule", () => {
    const pick = (name: string) =>
      new RegExp(`function ${name}[\\s\\S]*?\\n\\}`).exec(DASHBOARD_HTML)![0];
    const kinds = /const VALUE_KINDS = \{[\s\S]*?\n\};/.exec(DASHBOARD_HTML)![0];
    const source = `${pick("plural")}\n${pick("valueTitle")}\n${kinds}`;
    const valueTitle = new Function(`${source}; return valueTitle;`)() as (
      entry: Record<string, string>,
    ) => string;
    expect(valueTitle({ kind: "email", rule: "pii-email", preview: "ab…om (25)" })).toBe(
      "Email address, masked\n" +
        "The model sees this stand-in; the real value stays on this machine.\n" +
        "Real value: ab…om, 25 characters\n" +
        "Found by rule pii-email",
    );
    expect(valueTitle({ kind: "odd", preview: "a… (1)" })).toBe(
      "odd, masked\n" +
        "The model sees this stand-in; the real value stays on this machine.\n" +
        "Real value: a…, 1 character",
    );
  });

  it("marks only the user of a home directory's stand-in", () => {
    const pick = (name: string) =>
      new RegExp(`function ${name}[\\s\\S]*?\\n\\}`).exec(DASHBOARD_HTML)![0];
    const kinds = /const VALUE_KINDS = \{[\s\S]*?\n\};/.exec(DASHBOARD_HTML)![0];
    const source = [
      "const OTHER = ''; const HELD_NOTICES = [];",
      kinds,
      ...["plural", "firstSentence", "valueTitle", "marksFor"].map(pick),
    ].join("\n");
    const marksFor = new Function("feed", `${source}; return marksFor;`)([
      { session: "s", standIn: "/home/qorvanbe", kind: "home" },
      { session: "s", standIn: "C:\\Users\\zelmtrop", kind: "home" },
      { session: "s", standIn: "/home/qorvanbe", type: "swapped", where: "reply text" },
      { session: "s", standIn: "web.example.invalid", kind: "host" },
    ]) as (id: string) => { plain: { text: string }[]; model: { text: string; back?: boolean }[] };
    const { plain, model } = marksFor("s");
    expect(plain.map((mark) => mark.text)).toEqual(["qorvanbe", "zelmtrop", "web.example.invalid"]);
    expect(model[0]).toMatchObject({ text: "qorvanbe", back: true });
  });

  it("counts stand-ins outside the messages, and past the cap, without marking them", () => {
    const pick = (name: string) =>
      new RegExp(`function ${name}[\\s\\S]*?\\n\\}`).exec(DASHBOARD_HTML)![0];
    const constant = (name: string) =>
      new RegExp(`const ${name} = [^;]*;`).exec(DASHBOARD_HTML)![0];
    const source = [
      constant("MARKS_MAX"),
      constant("PREFIX_CHARS"),
      "const wantIndexes = new WeakMap();",
      constant("SHOWN_FIELDS"),
      constant("WORD_CHAR"),
      "let unmarked = {};",
      ...["wantIndex", "standsWhole", "standInsIn", "outside", "markInto"].map(pick),
    ].join("\n");
    const page = new Function(
      "document",
      `${source}; return { outside, markInto, unmarked: () => unmarked };`,
    );
    const node = { append() {}, appendChild() {} };
    const document = { createElement: () => ({ dataset: {} }) };
    const { outside, markInto, unmarked } = page(document);
    const wants = [{ text: "Qzxv", type: "masked" }];
    const body = {
      messages: [{ role: "user", content: "Qzxv" }],
      system: "Qzxv",
      safeguards: [{ context: "Qzxv and Qzxv" }],
    };
    expect(outside(body, wants)).toEqual([{ count: 2, field: "safeguards" }]);
    expect(outside(undefined, wants)).toEqual([]);
    markInto(node, "Qzxv ".repeat(1005), wants, "");
    expect(unmarked()).toEqual({ masked: 5 });
  });

  it("lays out a reply's markdown without losing a word or a mark", () => {
    const pick = (name: string) =>
      new RegExp(`function ${name}\\([\\s\\S]*?\\n\\}`).exec(DASHBOARD_HTML)![0];
    const constant = (name: string) =>
      new RegExp(`const ${name} = [^;]*;`).exec(DASHBOARD_HTML)![0];
    type Node = { tag: string; type?: string; kids: (Node | string)[] };
    const element = (tag: string) => {
      const node = { tag, kids: [] as unknown[], dataset: {}, style: {} };
      const append = (...kids: unknown[]) => void node.kids.push(...kids);
      const appendChild = (kid: unknown) => (node.kids.push(kid), kid);
      return Object.assign(node, { append, appendChild });
    };
    const { prosePieces, markInto } = new Function(
      "document",
      "byClass",
      [
        ...["MARKS_MAX", "PREFIX_CHARS", "WORD_CHAR"].map(constant),
        "const wantIndexes = new WeakMap(); let unmarked = {};",
        ...["wantIndex", "standsWhole", "standInsIn", "prosePieces", "markInto"].map(pick),
        "return { prosePieces, markInto };",
      ].join("\n"),
    )({ createElement: element }, (tag: string, _: string, text?: string) =>
      Object.assign(element(tag), text === undefined ? {} : { textContent: text }),
    );
    const lay = (text: string, wanted = "db.example.invalid") => {
      const root = element("div");
      markInto(root, text, [{ text: wanted, type: "masked" }], "", prosePieces(root, text));
      const words = (node: Node | string): string =>
        typeof node === "string"
          ? node
          : ((node as unknown as { textContent?: string }).textContent ?? "") +
            node.kids.map(words).join("");
      const marks = (node: Node | string): string[] =>
        typeof node === "string"
          ? []
          : node.tag === "mark"
            ? [words(node)]
            : node.kids.flatMap(marks);
      const blocks = root.kids as Node[];
      return {
        blocks: blocks.map((block) => [block.tag, words(block)]),
        marks: blocks.flatMap(marks),
      };
    };
    const fence = "```";
    expect(
      lay(
        `## Why\nIt calls **db.example.invalid** and\nstops.\n- one \`x\`\n2. two\n> said\n` +
          `${fence}ts\nconst a = 1;\n\n# db.example.invalid\n${fence}\n|a|b|\n|-|-|\nend`,
      ),
    ).toEqual({
      blocks: [
        ["h4", "Why"],
        ["p", "It calls db.example.invalid and\nstops."],
        ["div", "\u2022one x"],
        ["div", "2.two"],
        ["blockquote", "said"],
        ["div", "ts"],
        ["pre", "const a = 1;\n\n# db.example.invalid"],
        ["pre", "|a|b|\n|-|-|"],
        ["p", "end"],
      ],
      marks: ["db.example.invalid", "db.example.invalid"],
    });
    // A value the markdown cuts in two is marked in both, and one in an
    // unclosed fence is still there.
    expect(lay("ask **Ann** Lee", "Ann** Lee").marks).toEqual(["Ann", " Lee"]);
    expect(lay(`${fence}\ndb.example.invalid`).marks).toEqual(["db.example.invalid"]);
  });

  it("marks a stand-in only where it stands whole, not inside a word", () => {
    const pick = (name: string) =>
      new RegExp(`function ${name}[\\s\\S]*?\\n\\}`).exec(DASHBOARD_HTML)![0];
    const constant = (name: string) =>
      new RegExp(`const ${name} = [^;]*;`).exec(DASHBOARD_HTML)![0];
    const source = [
      constant("PREFIX_CHARS"),
      constant("WORD_CHAR"),
      "const wantIndexes = new WeakMap();",
      ...["wantIndex", "standsWhole", "standInsIn"].map(pick),
    ].join("\n");
    const standInsIn = new Function(`${source}; return standInsIn;`)() as (
      text: string,
      wants: Array<{ text: string; type: string }>,
    ) => Array<{ at: number; end: number }>;
    const wants = [
      { text: "qzx", type: "masked" },
      { text: "/home/qzx", type: "masked" },
    ];
    const text = "qzxes, éqzx and qzx_1 stay; qzx, (qzx) and /home/qzx/a are marked";
    const found = standInsIn(text, wants).map((hit) => text.slice(hit.at, hit.end));
    expect(found).toEqual(["qzx", "qzx", "/home/qzx"]);
  });

  it("says a size in the largest unit that keeps it at least one", () => {
    const source = /function bytes[\s\S]*?\n\}/.exec(DASHBOARD_HTML)![0];
    const bytes = new Function(`${source}; return bytes;`)() as (chars: number) => string;
    expect(bytes(512)).toBe("0.5 KiB");
    expect(bytes(355276)).toBe("346.9 KiB");
    expect(bytes(5 * 1048576)).toBe("5.0 MiB");
    expect(bytes(11503.5 * 1048576)).toBe("11.2 GiB");
    expect(bytes(3 * 1024 ** 5)).toBe("3072.0 TiB");
  });

  it("says a session's shaping and cache in a line", () => {
    const pick = (name: string) =>
      new RegExp(`function ${name}[\\s\\S]*?\\n\\}`).exec(DASHBOARD_HTML)![0];
    const source = [
      "count",
      "bytes",
      "tokensSaved",
      "costSaved",
      "breakCounts",
      "shapingWrote",
      "tallyLine",
    ]
      .map(pick)
      .join("\n");
    const tallyLine = new Function(`${source}; return tallyLine;`)() as (
      tally?: Record<string, number>,
    ) => string;
    const none = {
      shapedMasked: 0,
      shapedCompacted: 0,
      shapedDeduped: 0,
      shapedSavedChars: 0,
      usageInput: 0,
      usageCacheRead: 0,
      usageCacheWrite: 0,
      usageOutput: 0,
      cacheBreaksAgent: 0,
      cacheBreaksShaping: 0,
    };
    expect(tallyLine(undefined)).toBe("");
    expect(tallyLine(none)).toBe("");
    const line = tallyLine({
      ...none,
      shapedMasked: 4,
      shapedDeduped: 1,
      shapedSavedChars: 2 * 1048576,
      shapedSavedCost: -1500,
      usageInput: 10,
      usageCacheRead: 90,
    });
    expect(line).toContain(
      "Shaping: 4 stubbed, 1 repeats, 2.0 MiB saved, about -1,500 input tokens",
    );
    expect(line).toContain("Cache: 90% read of 100 prompt tokens, no breaks");
    const shaped = { ...none, shapedMasked: 1, shapedSavedChars: 1024, shapedSavedCost: 900 };
    expect(tallyLine({ ...shaped, shapedSavedCostUnpruned: 600 })).toBe(
      "Shaping: 1 stubbed, 1.0 KiB saved, about 300 input tokens, opencode not counted",
    );
    expect(tallyLine({ ...shaped, shapedSavedCostUnpruned: 900 })).toBe(
      "Shaping: 1 stubbed, 1.0 KiB saved, not estimated on opencode",
    );
    expect(line).not.toContain("compacted");
    expect(tallyLine({ ...none, usageCacheRead: 1, cacheBreaksShaping: 2 })).toBe(
      "Cache: 100% read of 1 prompt tokens, 0 agent / 2 shaping breaks",
    );
    expect(tallyLine({ ...none, usageCacheRead: 1, cacheBreaksRedaction: 1 })).toBe(
      "Cache: 100% read of 1 prompt tokens, 0 agent / 1 redaction / 0 shaping breaks",
    );
    const rewrote = { ...none, usageCacheRead: 1, cacheBreaksShaping: 1 };
    expect(tallyLine({ ...rewrote, usageCacheWriteShaping: 2500 })).toBe(
      "Cache: 100% read of 1 prompt tokens, 0 agent / 1 shaping breaks, " +
        "2,500 tokens rewritten by shaping",
    );
  });

  it("lists sessions newest first, other traffic last", () => {
    expect(DASHBOARD_HTML).toContain("(a.id === OTHER) - (b.id === OTHER) || b.last - a.last");
  });

  it("cuts a guard notice to its first sentence for the page", () => {
    const source = /function firstSentence[\s\S]*?\n\}/.exec(DASHBOARD_HTML)![0];
    const firstSentence = new Function(`${source}; return firstSentence;`)() as (
      text: string,
    ) => string;
    expect(firstSentence("Not run: it would lose work. Use git stash. Or ask.")).toBe(
      "Not run: it would lose work.",
    );
    expect(firstSentence("No full stop here")).toBe("No full stop here");
  });

  it("leaves the chrome unselectable and the data selectable", () => {
    // A drag across the page paints nothing worth keeping.
    const rule = /user-select: none;/.exec(DASHBOARD_HTML);
    expect(rule).not.toBeNull();
    const chrome = DASHBOARD_HTML.slice(
      DASHBOARD_HTML.lastIndexOf("header, #verdict"),
      DASHBOARD_HTML.indexOf("-webkit-user-select"),
    );
    for (const selector of [
      "header",
      "#verdict",
      "#session_title",
      "#side h2",
      "#side h3",
      "#side dt",
      ".pick",
      ".turn_head",
      "summary",
      ".badge",
      ".key",
    ])
      expect(chrome).toContain(selector);
    // And what is worth copying is still selectable: the conversation and the
    // raw request, the figures, the kinds masked, the alerts.
    for (const selector of ["#viewer", "dd", ".kind", ".alert"]) {
      expect(chrome).not.toContain(selector + ",");
      expect(chrome).not.toContain(selector + " ");
    }
  });

  it("folds each turn on a click of its head, with the keyboard too", () => {
    // A turn is a details element, so it folds without any script of its own.
    expect(DASHBOARD_HTML).toContain("turn = document.createElement('details');");
    // The chevron points the way it will go.
    expect(DASHBOARD_HTML).toContain(".turn:not([open]) .turn_chev::before");
    // Its head stays in view while the turn is read.
    expect(DASHBOARD_HTML).toMatch(/\.turn_head \{\s+position: sticky; top: 0;/);
  });

  it("leaves Sessions open and Numbers shut, so the sessions read without the totals' bulk", () => {
    expect(DASHBOARD_HTML).toMatch(/<details class="section" id="fold_sessions" open>/);
    expect(DASHBOARD_HTML).toMatch(/<details class="section" id="fold_numbers">/);
  });

  it("keeps a result that is only a held-back notice shut, its head in red", () => {
    const source = /function fold\([\s\S]*?\n\}/.exec(DASHBOARD_HTML)![0];
    type Node = { [key: string]: unknown; textContent: string; children: Node[] };
    // A body knows the marks put in it; enough of the DOM for fold to ask.
    const node = (): Node => {
      const it: Node = {
        textContent: "",
        children: [],
        marks: [] as { type: string; text: string }[],
        classes: new Set<string>(),
        append: (...kids: Node[]) => it.children.push(...kids),
        appendChild: (kid: Node) => it.children.push(kid),
        classList: { add: (name: string) => (it.classes as Set<string>).add(name) },
        querySelectorAll: (selector: string) =>
          (it.marks as { type: string }[]).filter((mark) => selector.includes(mark.type)),
        querySelector: (selector: string) =>
          (it.marks as { type: string; text: string }[])
            .filter((mark) =>
              selector.includes(":not")
                ? !selector.includes(`[data-type=${mark.type}]`)
                : selector.includes(mark.type),
            )
            .map((mark) => ({ textContent: mark.text }))[0] ?? null,
      };
      return it;
    };
    const fold = new Function(
      "byClass",
      "document",
      "markInto",
      "MARK_KINDS",
      source + "\nreturn fold;",
    )(
      () => node(),
      { createElement: () => node() },
      (body: Node, text: string, wants: { type: string; text: string }[]) => {
        body.marks = wants.filter((want) => text.includes(want.text));
        return 0;
      },
      [["held", "mark[data-type=held]"]],
    );
    const notice = "Not run: this command uses the network.";
    const held = [{ type: "held", text: notice }];
    const blocked = fold("out", notice, notice + " Ask the user first.", held, "");
    expect(blocked.node.open).toBe(false);
    expect([...(blocked.node.classes as Set<string>)]).toEqual(["held"]);
    // Held back somewhere inside a longer output, it opens to show where.
    const inside = fold("out", "log", "line one\n" + notice, held, "");
    expect(inside.node.open).toBe(true);
    expect((inside.node.classes as Set<string>).size).toBe(0);
  });

  it("goes back to the newest session from the name", () => {
    expect(DASHBOARD_HTML).toContain(`<h1><a href="${DASHBOARD_PATH}"`);
  });

  it("says how much of a cut request the page holds", () => {
    // The cap is the proxy's, so the two cannot drift apart.
    expect(DASHBOARD_HTML).toContain(`', cut at ${BODY_BYTES_MAX / 1048576} MiB of '`);
    expect(DASHBOARD_HTML).toContain("function bytes(chars)");
    // A body is megabytes, so the page holds a few, not every one it read.
    expect(DASHBOARD_HTML).toContain(`const TEXTS_MAX = ${4};`);
    expect(DASHBOARD_HTML).toContain("while (texts.size > TEXTS_MAX)");
  });

  it("keeps as many events as the proxy does, in a box that scrolls", () => {
    expect(DASHBOARD_HTML).toContain(`const FEED_MAX = ${ENTRIES_MAX};`);
    // The page fills the window and the conversation scrolls in its own box.
    expect(DASHBOARD_HTML).toMatch(/#viewer \{\s+flex: 1; min-height: 0; overflow: auto;/);
    expect(DASHBOARD_HTML).toMatch(/height: 100vh; display: flex; flex-direction: column;/);
  });

  it("turns away a name that is not local, and reads a bad `since` as zero", async () => {
    const handler = createHandler(
      DEFAULT_ROUTES,
      upstream(() => Response.json({})),
    );
    for (const path of ["/dashboard", "/dashboard/activity"])
      expect((await handler(dashboard(path, "evil.example"))).status).toBe(403);
    expect((await activity(handler, "?since=abc")).entries).toEqual([]);
    expect((await activity(handler, "?since=1.5")).entries).toEqual([]);
  });

  it("answers while the self-test has not passed", async () => {
    const handler = createHandler(
      DEFAULT_ROUTES,
      upstream(() => Response.json({})),
      undefined,
      true,
    );
    expect((await handler(dashboard("/dashboard"))).status).toBe(200);
    expect((await handler(dashboard("/dashboard/activity"))).status).toBe(200);
  });
});

// Enough of a DOM to nest in: parents, classes and the selectors the page asks with.
class Node {
  tag: string;
  kids: Array<Node | string> = [];
  parent: Node | null = null;
  className = "";
  dataset: Record<string, string> = {};
  style = { setProperty() {} };
  open = false;
  value = "";
  scrolled = 0;
  scrollTop = 0;
  scrollHeight = 0;
  [more: string]: any;
  constructor(tag: string) {
    this.tag = tag;
  }
  get children() {
    return this.kids.filter((kid): kid is Node => typeof kid !== "string");
  }
  get firstChild() {
    return this.children[0];
  }
  get parentElement() {
    return this.parent;
  }
  get textContent(): string {
    return this.kids.map((kid) => (typeof kid === "string" ? kid : kid.textContent)).join("");
  }
  set textContent(text: string) {
    this.kids = text === "" ? [] : [String(text)];
  }
  get classList() {
    const names = () => this.className.split(" ").filter(Boolean);
    const set = (name: string, on: boolean) => {
      const rest = names().filter((each) => each !== name);
      this.className = (on ? [...rest, name] : rest).join(" ");
    };
    return {
      contains: (name: string) => names().includes(name),
      add: (name: string) => set(name, true),
      remove: (name: string) => set(name, false),
      toggle: (name: string, on = !names().includes(name)) => set(name, on),
    };
  }
  adopt(kids: Array<Node | string>) {
    for (const kid of kids)
      if (typeof kid !== "string") {
        if (kid.parent) kid.parent.kids = kid.parent.kids.filter((each) => each !== kid);
        kid.parent = this;
      }
    return kids;
  }
  append(...kids: Array<Node | string>) {
    this.kids.push(...this.adopt(kids));
  }
  prepend(...kids: Array<Node | string>) {
    this.kids.unshift(...this.adopt(kids));
  }
  appendChild(kid: Node) {
    this.append(kid);
    return kid;
  }
  replaceChildren(...kids: Array<Node | string>) {
    this.kids = [];
    this.append(...kids);
  }
  addEventListener(type: string, listener: () => void) {
    this["on" + type] = listener;
  }
  setAttribute() {}
  scrollIntoView() {
    this.scrolled++;
  }
  getBoundingClientRect() {
    return { top: 0, bottom: 0 };
  }
  matches(selector: string): boolean {
    const nots = [...selector.matchAll(/:not\(([^)]*)\)/g)].map((found) => found[1]!);
    const bare = selector.replace(/:not\([^)]*\)/g, "");
    if (bare.includes(":") || nots.some((not) => this.matches(not))) return false;
    const parts = bare.match(/\[[^\]]*\]|\.[\w-]+|^[\w-]+/g) ?? [];
    return parts.every((part) => {
      if (part.startsWith(".")) return this.classList.contains(part.slice(1));
      if (!part.startsWith("[")) return this.tag === part;
      const [, name, value] = /\[data-([\w-]+)(?:="?([^"\]]*)"?)?\]/.exec(part)!;
      const held = this.dataset[name!];
      return held !== undefined && (value === undefined || held === value);
    });
  }
  querySelectorAll(selector: string): Node[] {
    if (selector.startsWith(":scope > "))
      return this.children.filter((kid) => kid.matches(selector.slice(9)));
    return this.children.flatMap((kid) => [
      ...(kid.matches(selector) ? [kid] : []),
      ...kid.querySelectorAll(selector),
    ]);
  }
  querySelector(selector: string): Node | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }
  closest(selector: string): Node | null {
    return this.matches(selector) ? this : (this.parent?.closest(selector) ?? null);
  }
  contains(other: unknown): boolean {
    return this === other || this.children.some((kid) => kid.contains(other));
  }
}

describe("sub agents in the conversation", () => {
  const PARSER = "Read the parser tests. Say which of them fail.";
  const DOCS = "Check the docs for stale commands.";
  const LOST = "Count the lines of the vendored code.";
  const call = (id: string, input: object) => ({ type: "tool_use", id, name: "Task", input });
  const conversationOf = (...messages: unknown[]) =>
    JSON.stringify({ tools: [{ name: "Task" }], messages });
  const MAIN = conversationOf(
    { role: "user", content: "look around" },
    { role: "assistant", content: [call("a", { prompt: PARSER })] },
    { role: "user", content: [{ type: "tool_result", tool_use_id: "a", content: "ok" }] },
    {
      role: "assistant",
      content: [call("b", { command: `local-llm start --bg "${DOCS}"` })],
    },
  );
  const asked = (brief: string, said: string) =>
    conversationOf({ role: "user", content: brief }, { role: "assistant", content: said });
  const main = { id: 1, session: "s1", main: true, time: 1, turn: 1 };
  const agent = (id: number, key: string, brief: string) => ({
    ...main,
    id,
    turn: 2,
    agent: { id: key, name: brief.split(".")[0], brief, model: "model-" + key },
  });
  const all = [agent(4, "lost", LOST), agent(3, "docs", DOCS), agent(2, "par", PARSER), main];

  async function open(requests: unknown[], bodies: Record<number, string>) {
    const nodes = new Map<string, Node>();
    // What the page finds by id hangs off one root: the side grips move it.
    const root = new Node("main");
    const byId = (id: string) => {
      const held = nodes.get(id) ?? nodes.set(id, new Node("div")).get(id)!;
      held.parent ??= root;
      return held;
    };
    const answers: Record<string, unknown> = {
      "/dashboard/activity?since=0": {
        entries: [{ id: 1, time: 1, type: "request", route: "anthropic", session: "s1" }],
        next: 1,
        stats: { leaked: 0, kinds: {}, routes: {}, requests: 0, startedAt: Date.now() },
        watch: { known: 0, terms: 0, action: "flag" },
        sessions: [{ id: "s1", name: "claude 1" }],
      },
    };
    const serve = (list: unknown[], more: Record<number, string>) => {
      answers["/dashboard/requests"] = { enabled: true, keep: 20, requests: list };
      for (const [id, text] of Object.entries(more)) answers["/dashboard/request?id=" + id] = text;
    };
    serve(requests, bodies);
    const fetched: string[] = [];
    const fetch = async (url: string) => {
      fetched.push(url);
      const answer = answers[url];
      return { ok: answer !== undefined, json: async () => answer, text: async () => answer };
    };
    const document = {
      getElementById: byId,
      createElement: (tag: string) => new Node(tag),
      querySelectorAll: () => [],
    };
    const storage = { getItem: () => null, setItem() {} };
    const intervals: (() => Promise<void>)[] = [];
    const script = DASHBOARD_HTML.split("<script>")[1]!.split("</script>")[0]!;
    new Function("document", "fetch", "localStorage", "window", "setInterval", script)(
      document,
      fetch,
      storage,
      {},
      (run: () => Promise<void>) => intervals.push(run),
    );
    const settle = () => new Promise((resolve) => setTimeout(resolve, 20));
    await settle();
    const viewer = byId("viewer");
    let polled = 1;
    const poll = async (...entries: unknown[]) => {
      answers["/dashboard/activity?since=" + polled] = {
        ...(answers["/dashboard/activity?since=0"] as object),
        entries,
        next: ++polled,
      };
      await intervals[0]!();
      await settle();
    };
    const blocks = () => viewer.querySelectorAll(".sub");
    const block = (name: string) =>
      blocks().find((each) => each.querySelector(".sub_name")!.textContent.startsWith(name))!;
    const toggle = async (node: Node, shown: boolean) => {
      node.open = shown;
      await node.ontoggle();
      await settle();
    };
    const asks = (id: number) =>
      fetched.filter((url) => url === "/dashboard/request?id=" + id).length;
    return { byId, viewer, serve, poll, blocks, block, toggle, asks, settle };
  }
  const bodies = {
    1: MAIN,
    2: asked(PARSER, "two of them"),
    3: asked(DOCS, "one is stale"),
    4: asked(LOST, "plenty"),
  };
  // The call a block stands after, newest first as the page shows a turn.
  const before = (node: Node) => {
    const kin = node.parent!.children;
    return kin[kin.indexOf(node) - 1]?.dataset.call;
  };

  it("puts each block after the call that started it, the unmatched one apart", async () => {
    const page = await open(all, bodies);
    expect(page.blocks()).toHaveLength(3);
    const [parser, docs] = [page.block("Read"), page.block("Check")];
    expect(docs.parent).toBe(parser.parent!);
    expect(before(parser)).toBe("a");
    expect(before(docs)).toBe("b");
    const others = page.viewer.querySelector(".others")!;
    expect(others.parent!.classList.contains("latest")).toBe(true);
    expect(others.firstChild!.textContent).toBe("Other sub agents");
    expect(page.block("Count").parent).toBe(others);
    expect(parser.querySelector(".sub_tag")!.textContent).toBe("Sub agent");
    expect(parser.querySelector(".sub_model")!.textContent).toBe("model-par");
    expect(page.blocks().map((node) => node.open)).toEqual([false, false, false]);
  });

  it("loads a block when opened, follows it, and keeps it across a refresh", async () => {
    const page = await open(all, bodies);
    expect([page.asks(2), page.asks(3), page.asks(4)]).toEqual([0, 0, 0]);
    await page.toggle(page.block("Read"), true);
    expect(page.block("Read").textContent).toContain("two of them");
    expect([page.asks(2), page.asks(3)]).toEqual([1, 0]);
    // Its messages do not read as the reader's, nor as the main agent's.
    const glyphs = page.block("Read").querySelectorAll(".glyph");
    const names = [...glyphs].map((glyph) => glyph.textContent);
    expect(names).toContain("Main chat asked");
    expect(names).toContain("Sub agent");
    expect(names).not.toContain("You");
    expect(names).not.toContain("Agent");
    // Its turn shut by the reader, the conversation's own left as they were.
    const inner = page.block("Read").querySelector("details.turn")!;
    await page.toggle(inner, false);
    page.serve([{ ...main, id: 5 }, ...all.slice(0, 3)], { 5: MAIN });
    // A poll draws the conversation again only for news of this session.
    const news = (id: number) => ({ id, time: id, type: "request", session: "s1" });
    await page.poll(news(5));
    expect(page.block("Read").open).toBe(true);
    expect(page.block("Check").open).toBe(false);
    expect(page.block("Read").querySelector("details.turn")!.open).toBe(false);
    expect(page.viewer.querySelector("details.turn")!.open).toBe(true);
    expect(page.asks(2)).toBe(1);
    // Its own newer request is drawn in the block, the conversation left alone.
    const turn = page.viewer.children[0];
    const newer = { ...agent(6, "par", PARSER), time: 2 };
    page.serve([newer, { ...main, id: 5 }, ...all.slice(0, 2)], {
      6: asked(PARSER, "three now"),
    });
    await page.poll(news(6));
    expect(page.viewer.children[0]).toBe(turn!);
    expect(page.block("Read").textContent).toContain("three now");
  });

  it("jumps to a block from its button, the conversation still the view", async () => {
    const page = await open(all, bodies);
    const button = page.byId("agents").children.find((each) => each.dataset.key === "docs")!;
    await button.onclick();
    await page.settle();
    expect(page.block("Check").open).toBe(true);
    expect(page.block("Check").scrolled).toBe(1);
    expect(page.block("Check").textContent).toContain("one is stale");
    expect(page.viewer.textContent).toContain("look around");
  });

  it("lands on a leak inside a sub agent's block", async () => {
    const page = await open(all, bodies);
    const leak = {
      id: 9,
      time: 9,
      type: "leaked",
      session: "s1",
      turn: 2,
      where: "messages[1].content",
      start: 0,
      length: 3,
      preview: "o\u2026 (3)",
    };
    await page.poll(leak);
    await page.byId("alerts").children[0]!.onclick();
    await page.settle();
    const docs = page.block("Check");
    expect(docs.open).toBe(true);
    const spot = docs.querySelector('mark[data-leak="9"]')!;
    expect(spot.scrolled).toBe(1);
    expect(spot.classList.contains("at")).toBe(true);
  });

  it("pins the older request a sub agent's newest no longer holds", async () => {
    const newest = { ...agent(8, "par", PARSER), turn: 3 };
    const page = await open([newest, agent(2, "par", PARSER), main], {
      ...bodies,
      8: asked(PARSER, "compacted"),
    });
    const where = "messages[1].content";
    const leak = { id: 9, time: 9, type: "leaked", session: "s1", turn: 2, where, start: 0 };
    await page.poll({ ...leak, length: 3, preview: "t\u2026 (3)" });
    await page.byId("alerts").children[0]!.onclick();
    await page.settle();
    expect(page.blocks()).toHaveLength(0);
    expect(page.viewer.textContent).toContain("two of them");
    const back = page.byId("view_note").children.at(-1)!;
    expect(back.textContent).toBe("show newest");
    await back.onclick();
    await page.settle();
    expect(page.viewer.textContent).toContain("look around");
    expect(page.blocks()).toHaveLength(1);
  });

  it("still shows them when no request of the session's own is kept", async () => {
    const page = await open(all.slice(0, 3), bodies);
    expect(page.blocks()).toHaveLength(3);
    expect(page.block("Read").parent!.className).toBe("others");
  });

  it("shows a session without any as before", async () => {
    const page = await open([main], bodies);
    expect(page.blocks()).toHaveLength(0);
    expect(page.viewer.querySelector(".others")).toBeNull();
    expect(page.byId("agents").hidden).toBe(true);
    expect(page.viewer.textContent).toContain("look around");
  });
});

it("a brief is compared with its line breaks and indents collapsed", () => {
  const source = /function squash\(text\) \{[\s\S]*?\n\}/.exec(DASHBOARD_HTML)?.[0];
  const squash = new Function(`${source}; return squash;`)() as (text: string) => string;
  expect(squash("  Assess this\n\n  class's tests ")).toBe("Assess this class's tests");
});
