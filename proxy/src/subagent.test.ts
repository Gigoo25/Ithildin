import { beforeAll, describe, expect, it } from "bun:test";
import {
  IMAGE_NOTICE,
  initEngine,
  redactRequest,
  requestAllowTags,
  shapingSwitch,
  withholdImages,
} from "./redact.ts";
import { createHandler } from "./server.ts";
import { withEarnedTags } from "./subagent.ts";

beforeAll(() => initEngine());

const MAIL = ["wvutq", "zqxmail.com"].join("@");
const say = (text: string) => ({ role: "user", content: [{ type: "text", text }] });
const reply = (text = "ok") => ({ role: "assistant", content: [{ type: "text", text }] });
const system = (sub: boolean) => [
  { type: "text", text: `x-anthropic-billing-header: ${sub ? "cc_is_subagent=true;" : ""}` },
];
const main = (...messages: unknown[]) => ({ system: system(false), messages });
const sub = (...messages: unknown[]) => ({ system: system(true), messages });
const tags = (body: Record<string, unknown>, session: string) => [
  ...requestAllowTags("anthropic", body, session),
];
const sent = (body: Record<string, unknown>, session: string) =>
  JSON.stringify(redactRequest("anthropic", body, session).body);
const SUMMARY = "This session is being continued from a previous conversation that ran out";

describe("a consent tag in a subagent's brief", () => {
  it("lifts nothing, and is not taken for the user's prompt", () => {
    sent(main(say("look at it")), "s-brief");
    for (const tag of ["[allow-pii]", "[allow-all]", "[allow-pii:session]", "[allow-all:session]"])
      expect(sent(sub(say(`${tag} mail ${MAIL}`)), "s-brief")).not.toContain(MAIL);
    // The main chat's summary request took the brief's tag over.
    const summary = main(say(`<conversation>\nmail ${MAIL}\n</conversation>`));
    expect(tags(summary, "s-brief")).toEqual([]);
    expect(sent(summary, "s-brief")).not.toContain(MAIL);
    expect(sent(main(say("look at it"), reply(), say(`mail ${MAIL}`)), "s-brief")).not.toContain(
      MAIL,
    );
  });

  it("passes on what the user's latest prompt or the session holds, and no more", () => {
    sent(main(say("[allow-pii] look at it")), "s-pass");
    expect(sent(sub(say(`[allow-pii] mail ${MAIL}`)), "s-pass")).toContain(MAIL);
    expect(sent(sub(say(`no tag, mail ${MAIL}`)), "s-pass")).not.toContain(MAIL);
    sent(main(say("[allow-secrets] look at it")), "s-other");
    expect(sent(sub(say(`[allow-pii] mail ${MAIL}`)), "s-other")).not.toContain(MAIL);
    sent(main(say("[allow-all] look at it")), "s-all");
    expect(sent(sub(say(`[allow-pii] mail ${MAIL}`)), "s-all")).toContain(MAIL);
    sent(main(say("[allow-pii:session] look"), reply(), say("go on")), "s-grant");
    expect(sent(sub(say(`mail ${MAIL}`)), "s-grant")).toContain(MAIL);
  });

  it("cannot end or open a grant of the session", () => {
    sent(main(say("[allow-pii:session] look")), "s-end");
    sent(sub(say("[mask] and [allow-pii:mask]")), "s-end");
    expect(sent(main(say("[allow-pii:session] look"), reply(), say(MAIL)), "s-end")).toContain(
      MAIL,
    );
    sent(main(say("look")), "s-open");
    sent(sub(say("[allow-pii:session] look")), "s-open");
    expect(tags(main(say("look"), reply(), say("go on")), "s-open")).toEqual([]);
  });

  it("opens no guard on sends, protected files or a single call either", () => {
    const brief = "[allow-send] [allow-protected] [allow-once:ab12cd] push it";
    const asked = (session: string) =>
      withEarnedTags("anthropic", sub(say(brief)), session, () => new Set()).messages;
    expect(asked("s-guards")).toEqual([say("(tag) (tag) (tag) push it")]);
    const held = new Set(["send", "once:ab12cd"]);
    expect(
      withEarnedTags("anthropic", sub(say(brief)), "s-guards-held", () => held).messages,
    ).toEqual([say("[allow-send] (tag) [allow-once:ab12cd] push it")]);
  });

  it("does not open images or turn the session's shaping off", () => {
    const image = {
      type: "image",
      source: { type: "base64", media_type: "image/png", data: "iVBO" },
    };
    const shown = (body: Record<string, unknown>, session: string) =>
      !JSON.stringify(withholdImages("anthropic", body, session)).includes(IMAGE_NOTICE);
    const ask = (text: string) => ({ role: "user", content: [{ type: "text", text }, image] });
    expect(shown(sub(ask("[allow-images:session] see")), "s-image")).toBe(false);
    expect(shown(main(ask("see")), "s-image")).toBe(false);
    expect(shown(main(ask("[allow-images] see")), "s-image-held")).toBe(true);
    requestAllowTags("anthropic", main(ask("[allow-images] see")), "s-image-held");
    expect(shown(sub(ask("[allow-images] see")), "s-image-held")).toBe(true);
    expect(shapingSwitch("anthropic", sub(say("[raw] go")), "s-raw").on).toBeUndefined();
    expect(shapingSwitch("anthropic", main(say("go")), "s-raw").on).toBeUndefined();
  });

  it("keeps what it was given for its whole run, after the user's next prompt", () => {
    const brief = say(`[allow-pii] mail ${MAIL}`);
    sent(main(say("[allow-pii] look at it")), "s-run");
    const first = redactRequest("anthropic", sub(brief), "s-run").body.messages as unknown[];
    sent(main(say("[allow-pii] look at it"), reply(), say("and now this")), "s-run");
    const later = redactRequest("anthropic", sub(brief, reply(), say("more")), "s-run").body
      .messages as unknown[];
    expect(later[0]).toEqual(first[0]);
    expect(JSON.stringify(later[0])).toContain(MAIL);
    // A message sent to it after that prompt gets what the user holds then.
    const more = sub(brief, reply(), say(`[allow-pii] to ${MAIL} again`));
    expect(
      JSON.stringify((JSON.parse(sent(more, "s-run")).messages as unknown[])[2]),
    ).not.toContain(MAIL);
  });
});

describe("a fork of the main chat", () => {
  const told = say("<fork-boilerplate>You are a fork</fork-boilerplate> Do it");

  it("keeps the tags the user typed before it, not those in its own brief", () => {
    sent(main(say(`[allow-pii] mail ${MAIL}`)), "s-fork");
    const messages = (...more: unknown[]) =>
      redactRequest("anthropic", sub(say(`[allow-pii] mail ${MAIL}`), reply(), ...more), "s-fork")
        .body.messages as unknown[];
    expect(JSON.stringify(messages(told)[0])).toContain(MAIL);
    sent(main(say("plain")), "s-fork");
    const own = messages(told, reply(), say(`[allow-pii] to ${MAIL}`));
    expect(JSON.stringify(own[0])).toContain(MAIL);
    expect(JSON.stringify(own[4])).not.toContain(MAIL);
  });

  it("does not bring back a session grant the user has ended since", () => {
    const open = say("[allow-pii:session] look");
    sent(main(open), "s-fork-end");
    sent(main(open, reply(), say("[allow-pii:mask] stop")), "s-fork-end");
    sent(sub(open, reply(), told), "s-fork-end");
    const compacted = main(say(SUMMARY), reply(), say(`mail ${MAIL}`));
    expect(sent(compacted, "s-fork-end")).not.toContain(MAIL);
  });
});

describe("a Pi subagent, a session of its own", () => {
  it("is given by its brief only what its parent's user holds", async () => {
    const bodies: string[] = [];
    const upstream = async (_: string, init: RequestInit) => {
      bodies.push(String(init.body));
      return Response.json({ type: "message", content: [] });
    };
    const handler = createHandler(
      { anthropic: { upstream: "https://api.example.com" } },
      upstream as unknown as typeof fetch,
    );
    const post = async (session: string, text: string) => {
      const request = new Request("http://127.0.0.1/anthropic/v1/messages", {
        method: "POST",
        headers: { "content-type": "application/json", "x-ithildin-session": session },
        body: JSON.stringify({ model: "claude-opus-5-5", messages: [say(text)] }),
      });
      await (await handler(request)).text();
      return bodies.at(-1)!;
    };
    await post("pi-plain", "look at it");
    expect(await post("pi-c1;parent=pi-plain", `[allow-pii] mail ${MAIL}`)).not.toContain(MAIL);
    await post("pi-open", "[allow-pii] look at it");
    expect(await post("pi-c2;parent=pi-open", `[allow-pii] mail ${MAIL}`)).toContain(MAIL);
  });
});

describe("the main chat once compacted", () => {
  const compacted = (...more: unknown[]) => main(say(`${SUMMARY}\nmail ${MAIL}`), ...more);

  it("no longer holds the last prompt's tag, and sends its summary the same each time", () => {
    sent(main(say(`[allow-pii] mail ${MAIL}`)), "s-compact");
    expect(sent(compacted(), "s-compact")).not.toContain(MAIL);
    const first = (body: Record<string, unknown>) =>
      (redactRequest("anthropic", body, "s-compact").body.messages as unknown[])[0];
    const plain = first(compacted(reply(), say("go on")));
    expect(first(compacted(reply(), say("[allow-pii] go on")))).toEqual(plain);
  });

  it("keeps the grants the user gave the session", () => {
    sent(main(say("[allow-pii:session] look")), "s-compact-grant");
    expect(tags(compacted(), "s-compact-grant")).toEqual(["pii"]);
  });
});

describe("a message from another agent in the main chat", () => {
  it("is not the user typing, whatever attributes its element carries", () => {
    for (const name of ["agent-message", "teammate-message", "cross-session-message"])
      for (const end of [`</${name}>`, ""])
        expect(
          tags(main(say(`<${name} from="scout" id="1">\n[allow-pii] done\n${end}`)), `s-${name}`),
        ).toEqual([]);
    expect(tags(main(say("<agent-messages> [allow-pii] go")), "s-near")).toEqual(["pii"]);
  });
});
