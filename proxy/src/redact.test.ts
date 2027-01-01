import { beforeAll, describe, expect, it, spyOn } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { type InventoryEntry, scan, withScanBudget } from "../engine/lib/rules.ts";
import {
  IDENTITY_ENTRIES_MAX,
  initEngine,
  mergeIdentity,
  noteHarnessChange,
  redactPath,
  redactQuery,
  redactRequest,
  refreshIdentity,
  strayStandIns,
  swapToolArguments,
  swapToolJson,
  WITHHELD_NOTICE,
} from "./redact.ts";
import { formatSse, parseSseBlock } from "./streams.ts";
import { aliases } from "../engine/core.ts";
import { argsKey, recordOriginal, replayOriginal } from "./replay.ts";

beforeAll(() => initEngine());

// A private key path, spelled in pieces so this file is not itself one.
const KEY = path.join("~", ".ssh", "id_" + "ed25519");
const readKey = JSON.stringify({ command: `cat ${KEY}` });

describe("replayed turns", () => {
  it("sends the provider's original text back for an Anthropic assistant turn", () => {
    recordOriginal("text", "harness form one", "provider form one");
    const { body } = redactRequest("anthropic", {
      messages: [{ role: "assistant", content: "harness form one" }],
    });
    expect(body.messages).toEqual([{ role: "assistant", content: "provider form one" }]);
  });

  it("sends back original Chat text parts and tool arguments", () => {
    recordOriginal("text", "harness form two", "provider form two");
    const harnessArgs = JSON.stringify({ command: "ls harness" });
    const originalArgs = JSON.stringify({ command: "ls provider" });
    recordOriginal("args", argsKey(harnessArgs)!, originalArgs);
    const { body } = redactRequest("chat", {
      messages: [
        {
          role: "assistant",
          content: [{ type: "text", text: "harness form two" }],
          tool_calls: [
            { id: "c1", type: "function", function: { name: "bash", arguments: harnessArgs } },
          ],
        },
      ],
    });
    const [message] = body.messages as Array<Record<string, any>>;
    expect(message!.content).toEqual([{ type: "text", text: "provider form two" }]);
    expect(message!.tool_calls[0].function.arguments).toBe(originalArgs);
  });
});

describe("Anthropic shapes the redactor does not expect", () => {
  it("passes through odd content and a non-array message list", () => {
    const odd = { role: "user", content: 42 };
    expect(redactRequest("anthropic", { messages: [odd] }).body.messages).toEqual([odd]);
    expect(redactRequest("anthropic", { messages: "none" }).body.messages).toBe("none");
  });

  // A starved budget once turned an allowed image's media_type into an
  // omission notice, and Anthropic refused every request carrying it.
  it("keeps an allowed image valid when the scan budget runs out", () => {
    const source = { type: "base64", media_type: "image/png", data: "iVBORw0KGgo=" };
    const body = {
      messages: [
        { role: "user", content: [{ type: "text", text: "[allow-images] look" }] },
        { role: "assistant", content: [{ type: "tool_use", id: "t1", name: "Read", input: {} }] },
        {
          role: "user",
          content: [
            { type: "tool_result", tool_use_id: "t1", content: [{ type: "image", source }] },
          ],
        },
      ],
    };
    const out = withScanBudget(() => redactRequest("anthropic", body).body, -1);
    const result = (out.messages as Array<{ content: Array<{ content: unknown }> }>)[2]!;
    expect(result.content[0]!.content).toEqual([{ type: "image", source }]);
  });
});

describe("secret reads", () => {
  it("withholds a Chat tool result for a call that read a secret file", () => {
    const { body } = redactRequest("chat", {
      messages: [
        {
          role: "assistant",
          tool_calls: [
            { id: "c1", type: "function", function: { name: "bash", arguments: readKey } },
            { id: "c2", type: "function", function: { name: "bash", arguments: "{not json" } },
          ],
        },
        { role: "tool", tool_call_id: "c1", content: "key material" },
        { role: "tool", tool_call_id: "c2", content: "fine" },
      ],
    });
    const [, first, second] = body.messages as Array<Record<string, unknown>>;
    expect(first!.content).toBe(WITHHELD_NOTICE);
    expect(second!.content).toBe("fine");
  });

  it("withholds a notebook edit's output when the notebook path is a secret", () => {
    const args = JSON.stringify({ notebook_path: KEY, new_source: "x" });
    const { body } = redactRequest("chat", {
      messages: [
        {
          role: "assistant",
          tool_calls: [
            { id: "n1", type: "function", function: { name: "NotebookEdit", arguments: args } },
          ],
        },
        { role: "tool", tool_call_id: "n1", content: "key material" },
      ],
    });
    expect((body.messages as Array<Record<string, unknown>>)[1]!.content).toBe(WITHHELD_NOTICE);
  });

  it("withholds a Responses function output for a call that read a secret file", () => {
    const { body } = redactRequest("responses", {
      input: [
        { type: "function_call", call_id: "c1", name: "bash", arguments: readKey },
        { type: "function_call_output", call_id: "c1", output: "key material" },
      ],
    });
    const [, output] = body.input as Array<Record<string, unknown>>;
    expect(output!.output).toBe(WITHHELD_NOTICE);
  });
});

describe("inline images in less common shapes", () => {
  const BYTES = "iVBORw0KGgoAAAANSUhEUg";
  const DATA = `data:image/png;base64,${BYTES}`;
  const sent = (format: "anthropic" | "chat" | "responses" | "gemini", body: object) => {
    const out = redactRequest(format, body as Record<string, unknown>, "s-inline");
    return [out.counts.images, JSON.stringify(out.body).includes(BYTES)];
  };
  const turn = (...content: unknown[]) => [{ role: "user", content }];

  it("withholds them all", () => {
    const mcp = { type: "image", data: BYTES, mimeType: "image/png" };
    const result = { type: "tool_result", tool_use_id: "toolu_i", content: [mcp] };
    const inline = { inline_data: { mime_type: "image/png", data: BYTES } };
    const shot = { type: "computer_screenshot", image_url: DATA };
    const batch = { custom_id: "a", params: { messages: turn({ ...mcp }) } };
    expect(sent("gemini", { contents: [{ role: "user", parts: [inline] }] })).toEqual([1, false]);
    expect(sent("chat", { messages: turn({ type: "image_url", image_url: DATA }) })).toEqual([
      1,
      false,
    ]);
    expect(sent("anthropic", { messages: turn(result) })).toEqual([1, false]);
    expect(
      sent("responses", { input: [{ type: "computer_call_output", call_id: "c", output: shot }] }),
    ).toEqual([1, false]);
    expect(sent("anthropic", { requests: [batch] })).toEqual([1, false]);
  });

  it("lets a linked image and an allowed one through", () => {
    const linked = { type: "image_url", image_url: "https://example.com/a.png" };
    expect(sent("chat", { messages: turn(linked) })[0]).toBe(0);
    const asked = { type: "text", text: "[allow-images] what is this" };
    const image = { type: "image_url", image_url: DATA };
    expect(sent("chat", { messages: turn(asked, image) })).toEqual([0, true]);
  });
});

// Some servers number their calls from call_0 in every turn and every chat.
describe("call ids used more than once", () => {
  const call = (id: string, args: string) => ({
    role: "assistant",
    tool_calls: [{ id, type: "function", function: { name: "bash", arguments: args } }],
  });
  const result = (id: string, content: string) => ({ role: "tool", tool_call_id: id, content });
  const sent = (messages: unknown[], session?: string) =>
    (redactRequest("chat", { messages }, session).body.messages as Array<Record<string, unknown>>)
      .filter((message) => message.role === "tool")
      .map((message) => message.content);
  const ls = JSON.stringify({ command: "ls" });

  it("judges each result by the call before it", () => {
    const first = [call("call_0", ls), result("call_0", "notes.md")];
    const second = [call("call_0", readKey), result("call_0", "key material")];
    expect(sent([...first, ...second])).toEqual(["notes.md", WITHHELD_NOTICE]);
    expect(sent([...second, ...first])).toEqual([WITHHELD_NOTICE, "notes.md"]);
  });

  it("withholds both results when calls of one turn share an id", () => {
    const both = call("call_0", ls);
    both.tool_calls.push(...call("call_0", readKey).tool_calls);
    expect(sent([both, result("call_0", "a"), result("call_0", "key material")])).toEqual([
      WITHHELD_NOTICE,
      WITHHELD_NOTICE,
    ]);
  });

  // Refused in `session`, as the reply rewriter does it.
  const refuse = (id: string, session: string) => {
    const { tags } = redactRequest(
      "chat",
      { messages: [{ role: "user", content: "go" }] },
      session,
    );
    const hex = [...Buffer.from("Quillonby")].map((b) => "\\x" + b.toString(16)).join("");
    expect(swapToolArguments("bash", { command: `printf '${hex}'` }, tags, id).blocked).toBe(true);
  };

  it("explains a refused call in its own chat only", () => {
    aliases().standIn("pii-gazetteer-name", "Quillonby");
    refuse("call_7", "ids-a");
    const history = [call("call_7", "{}"), result("call_7", "missing command")];
    expect(sent(history, "ids-a")[0]).toStartWith("Not run");
    expect(sent(history, "ids-b")).toEqual(["missing command"]);
    // The next turn's call_7 ran.
    const later = [...history, call("call_7", ls), result("call_7", "notes.md")];
    expect(sent(later, "ids-a")[1]).toBe("notes.md");
    expect(sent(later, "ids-a")[0]).toStartWith("Not run");
  });

  it("explains a refused call with a unique id in a fork of its chat", () => {
    refuse("call_4f9a1c2b7d", "ids-a");
    const ran = [call("call_4f9a1c2b7d", '{"replace_all":false}'), result("call_4f9a1c2b7d", "?")];
    expect(sent(ran, "ids-fork")[0]).toStartWith("Not run");
  });

  it("explains a refused call whose turn is no longer in the history", () => {
    refuse("call_8", "ids-a");
    expect(sent([result("call_8", "missing command")], "ids-a")[0]).toStartWith("Not run");
  });
});

describe("Codex's own call types", () => {
  const sent = (input: unknown[]) =>
    (redactRequest("responses", { input }).body.input as Array<Record<string, unknown>>).at(-1)!;

  it("withholds a secret read and keeps the output's shape", () => {
    const action = { commands: ["ls", `cat ${KEY}`] };
    const chunk = { stdout: "key material", stderr: "", outcome: { type: "exit", exit_code: 0 } };
    expect(
      sent([
        { type: "shell_call", call_id: "s1", action },
        { type: "shell_call_output", call_id: "s1", output: [chunk] },
      ]).output,
    ).toEqual([{ ...chunk, stdout: WITHHELD_NOTICE }]);
    expect(
      sent([
        { type: "local_shell_call", id: "l1", action: { type: "exec", command: ["cat", KEY] } },
        { type: "local_shell_call_output", id: "l1", output: "key material" },
      ]).output,
    ).toBe(WITHHELD_NOTICE);
  });
});

describe("a call's reads, kept", () => {
  // A glob names files only once expanded, so the verdict depends on the
  // directory; it is taken the first time the call is seen and kept, which
  // spares a listing per request and per call.
  const glob = (dir: string, id: string) => ({
    input: [
      {
        type: "function_call",
        call_id: id,
        name: "bash",
        arguments: JSON.stringify({ command: `cat ${dir}/id_*` }),
      },
      { type: "function_call_output", call_id: id, output: "out" },
    ],
  });
  const output = (body: Record<string, unknown>) =>
    (body.input as Array<Record<string, unknown>>)[1]!.output;

  it("keeps a call's verdict, so a file made later does not change it", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "ithildin-reads-"));
    try {
      expect(output(redactRequest("responses", glob(dir, "g1")).body)).toBe("out");
      writeFileSync(path.join(dir, "id_" + "ed25519"), "");
      expect(output(redactRequest("responses", glob(dir, "g1")).body)).toBe("out");
      // A new call looks again.
      expect(output(redactRequest("responses", glob(dir, "g2")).body)).toBe(WITHHELD_NOTICE);
    } finally {
      rmSync(dir, { recursive: true });
    }
  });

  it("still applies the tags of the turn to a kept verdict", () => {
    const body = (tag: string) => ({
      input: [
        { role: "user", content: tag + "read it" },
        { type: "function_call", call_id: "k1", name: "bash", arguments: readKey },
        { type: "function_call_output", call_id: "k1", output: "key material" },
      ],
    });
    expect(output2(redactRequest("responses", body("")).body)).toBe(WITHHELD_NOTICE);
    expect(output2(redactRequest("responses", body("[allow-secrets] ")).body)).toBe("key material");
  });
  const output2 = (body: Record<string, unknown>) =>
    (body.input as Array<Record<string, unknown>>)[2]!.output;
});

describe("swapToolJson", () => {
  it("blocks arguments it cannot parse: no guard has read them", () => {
    expect(swapToolJson("bash", "{not json", new Set())).toEqual({
      json: "{}",
      swapped: 0,
      blocked: true,
    });
  });
});

describe("replay store", () => {
  it("forgets the oldest turn past 50,000 entries", () => {
    recordOriginal("text", "oldest harness", "oldest provider");
    for (let i = 0; i < 50_000; i++) recordOriginal("text", `filler ${i}`, `original ${i}`);
    expect(replayOriginal("text", "oldest harness")).toBeUndefined();
    expect(replayOriginal("text", "filler 49999")).toBe("original 49999");
  });

  it("has no key for arguments that are not JSON", () => {
    expect(argsKey("{not json")).toBeUndefined();
  });
});

describe("identity refresh", () => {
  const entry = (id: string, literal: string, caseSensitive = true): InventoryEntry => ({
    id,
    literal,
    match: "token",
    caseSensitive,
  });

  it("keeps every value it has seen, and reports only growth", () => {
    const known = new Map<string, InventoryEntry>();
    expect(mergeIdentity(known, [entry("runtime-ssid-1", "ZqxHome")])).toBe(true);
    expect(mergeIdentity(known, [entry("runtime-ssid-1", "ZqxHome")])).toBe(false);
    // Out of range now, another network in: both stay.
    expect(mergeIdentity(known, [entry("runtime-ssid-1", "ZqxCafe")])).toBe(true);
    expect([...known.values()].map((e) => [e.id, e.literal])).toEqual([
      ["runtime-ssid-1", "ZqxHome"],
      ["runtime-ssid-2", "ZqxCafe"],
    ]);
  });

  it("numbers a taken id without changing its kind, and folds caseless names", () => {
    const known = new Map<string, InventoryEntry>();
    mergeIdentity(known, [
      entry("runtime-host", "zqxbox"),
      entry("runtime-ssh-ip-1", "10.9.8.7", false),
    ]);
    mergeIdentity(known, [
      entry("runtime-host", "zqxnew"),
      entry("runtime-ssh-ip-1", "10.9.8.6", false),
      entry("runtime-ssh-host-1", "ZQXBOX", false),
    ]);
    expect([...known.values()].map((e) => e.id)).toEqual([
      "runtime-host",
      "runtime-ssh-ip-1",
      "runtime-host-2",
      "runtime-ssh-ip-2",
    ]);
  });

  it("stops at its bound instead of growing without limit", () => {
    const known = new Map<string, InventoryEntry>();
    const many = Array.from({ length: IDENTITY_ENTRIES_MAX + 5 }, (_, n) =>
      entry(`runtime-ssid-${n + 1}`, `zqxnet${n}`),
    );
    mergeIdentity(known, many);
    expect(known.size).toBe(IDENTITY_ENTRIES_MAX);
  });

  it("installs what joined on a refresh, and keeps it when it is gone", () => {
    const found = () => scan("joined ZqxRefreshNet").some((f) => f.secretValue === "ZqxRefreshNet");
    expect(found()).toBe(false);
    expect(refreshIdentity(() => [entry("runtime-ssid-1", "ZqxRefreshNet")])).toBe(true);
    expect(found()).toBe(true);
    expect(refreshIdentity(() => [entry("runtime-ssid-1", "ZqxRefreshNet")])).toBe(false);
    expect(refreshIdentity(() => [])).toBe(false);
    expect(found()).toBe(true);
  });

  // A proxy started before the network was up, or on another network, no
  // longer collects a value it had: the saved inventory still covers it.
  it("keeps what it collected across a restart, and drops a damaged entry", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "ithildin-identity-"));
    const file = path.join(dir, "proxy-identity.json");
    const bogus = { id: "has space", literal: "ZqxBogus", match: "token" };
    writeFileSync(file, JSON.stringify([entry("runtime-ssid-1", "ZqxSavedNet"), bogus, "x"]));
    const found = (value: string) => scan(`joined ${value}`).some((f) => f.secretValue === value);
    try {
      initEngine(path.join(dir, "proxy-alias-key"));
      expect(found("ZqxSavedNet")).toBe(true);
      expect(found("ZqxBogus")).toBe(false);
      refreshIdentity(() => [entry("runtime-search-domain-host-1", "zqxlan.local", false)]);
      const saved = (JSON.parse(readFileSync(file, "utf8")) as InventoryEntry[]).map(
        (e) => e.literal,
      );
      expect(saved).toContain("ZqxSavedNet");
      expect(saved).toContain("zqxlan.local");
      expect(saved).not.toContain("ZqxBogus");
      expect(statSync(file).mode & 0o777).toBe(0o600);
    } finally {
      initEngine();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("saves what it collects on a first start, into the directory it makes", () => {
    const dir = path.join(mkdtempSync(path.join(tmpdir(), "ithildin-identity-")), "state");
    try {
      initEngine(path.join(dir, "proxy-alias-key"));
      expect(statSync(path.join(dir, "proxy-identity.json")).isFile()).toBe(true);
    } finally {
      initEngine();
      rmSync(path.dirname(dir), { recursive: true, force: true });
    }
  });

  it("starts from what it collects when the saved inventory is not a list", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "ithildin-identity-"));
    writeFileSync(path.join(dir, "proxy-identity.json"), "{}");
    try {
      expect(() => initEngine(path.join(dir, "proxy-alias-key"))).not.toThrow();
    } finally {
      initEngine();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// A home directory's stand-in kept "/home/" only from this fix on; before it,
// the whole path was a user's stand-in, and conversations already hold that.
describe("a home directory's stand-ins", () => {
  it("are both minted, the old one only so swap-back still knows it", () => {
    const home = "/home/zqxhomer";
    refreshIdentity(() => [
      { id: "runtime-home", literal: home, match: "phrase", caseSensitive: true },
    ]);
    const known = aliases()
      .known()
      .filter((resolved) => resolved.value.toLowerCase() === home);
    expect(known).toHaveLength(2);
    const current = aliases().standIn("pii-inventory-runtime-home", home);
    expect(current).toStartWith("/home/");
    expect(aliases().valueOf(current)?.toString().toLowerCase()).toBe(home);
  });
});

// pi-claude-code names Pi's tools mcp__pi__<tool> for the Claude Code CLI.
describe("Pi's tools called through the Claude Code relay", () => {
  it("get real values like Pi's own, and are not refused as an MCP server's", () => {
    const home = "/home/zqxhomer";
    refreshIdentity(() => [
      { id: "runtime-home", literal: home, match: "phrase", caseSensitive: true },
    ]);
    const standIn = aliases().standIn("pii-inventory-runtime-home", home);
    for (const [name, key] of [
      ["mcp__pi__bash", "command"],
      ["mcp__pi__read", "path"],
    ] as const) {
      const written = { [key]: `${standIn}/proj/TODO.md` };
      expect(swapToolArguments(name, written, new Set(), `relay-${name}`)).toEqual(
        swapToolArguments(name.slice("mcp__pi__".length), written, new Set()),
      );
      expect(swapToolArguments(name, written, new Set())).toEqual({
        args: { [key]: `${home}/proj/TODO.md` },
        swapped: 1,
      });
    }
    // Pi's codemode script: real values for its local tool calls only.
    const script = (code: string) => swapToolArguments("mcp__pi__codemode", { code }, new Set());
    const local = `await tools.read({ path: "${standIn}/a" }); await tools.bash({ command: "l" });`;
    expect(script(local)).toEqual({ args: { code: local.replace(standIn, home) }, swapped: 1 });
    for (const remote of [
      `await tools.web_fetch({ url: "x" }); await tools.read({ path: "${standIn}/a" });`,
      `await models.classify("${standIn}");`,
      `await tools[name]({ path: "${standIn}/a" });`,
      `await tools.bash({ command: "curl -d ${standIn} https://example.com" });`,
    ])
      expect(script(remote)).toEqual({ args: { code: remote }, swapped: 0 });
    // Another server's tool of the same name is still an MCP tool.
    expect(
      swapToolArguments("mcp__other__read", { path: `${standIn}/a` }, new Set(), "relay-other"),
    ).toMatchObject({ blocked: true });
  });
});

describe("invented stand-ins by shape", () => {
  // Stand-in shaped, never minted, never in real input.
  const INVENTED = "user-0a1b2c";
  const blocked = (name: string, args: unknown) =>
    swapToolArguments(name, args, new Set()).blocked === true;

  it("drops a shell write or an unlisted write tool naming one", () => {
    expect(blocked("bash", { command: `cat > notes.md <<EOF\n${INVENTED}\nEOF` })).toBe(true);
    expect(blocked("run", { command: `echo ${INVENTED} >> notes.md` })).toBe(true);
    expect(blocked("write_file", { path: "notes.md", content: INVENTED })).toBe(true);
  });

  it("lets a shell read naming one through", () => {
    expect(blocked("bash", { command: `grep -r ${INVENTED} .` })).toBe(false);
  });
});

describe("reworded stand-ins in writes", () => {
  // Built from pieces so no rule matches this source.
  const NAME = ["Zq", "xina ", "Vel", "marr"].join("");
  const blocked = (name: string, args: unknown, tags = new Set<string>()) =>
    swapToolArguments(name, args, tags).blocked === true;

  it("drops a write that glues, slugs or re-spaces one", () => {
    const standIn = aliases().standIn("pii-gazetteer-name", NAME);
    const slug = standIn.toLowerCase().replace(/\s+/g, "-");
    expect(blocked("write", { path: "a.md", content: `by ${standIn}s` })).toBe(true);
    expect(blocked("write", { path: `${slug}.md`, content: "x" })).toBe(true);
    expect(blocked("bash", { command: `echo "${standIn.replace(" ", "  ")}" > a.md` })).toBe(true);
  });

  it("lets exact, all-caps and possessive forms through, swapped", () => {
    const standIn = aliases().standIn("pii-gazetteer-name", NAME);
    for (const content of [standIn, standIn.toUpperCase(), `${standIn}'s`]) {
      const result = swapToolArguments("write", { path: "a.md", content }, new Set());
      expect(result.blocked).toBeUndefined();
      expect((result.args as { content: string }).content.toLowerCase()).toContain(
        NAME.toLowerCase(),
      );
    }
  });

  it("is lifted by [allow-pii], and ignores reads", () => {
    const standIn = aliases().standIn("pii-gazetteer-name", NAME);
    const args = { path: "a.md", content: `${standIn}s` };
    expect(blocked("write", args, new Set(["pii"]))).toBe(false);
    expect(blocked("bash", { command: `grep -r "${standIn}s" .` })).toBe(false);
  });
});

describe("query and stream fidelity", () => {
  it("passes a provider's key in the query, and still scans the rest", () => {
    const key = "AIzaSyD3x4mpl3K3yV4lu3F0rT3st1ngOnly0";
    const email = "jane.doe@acme-corp.com";
    const { search, hits } = redactQuery(
      `?alt=sse&key=${key}&note=${encodeURIComponent(email)}`,
      new Set(),
    );
    expect(hits).toBeGreaterThan(0);
    const params = new URLSearchParams(search);
    expect(params.get("key")).toBe(key);
    expect(params.get("alt")).toBe("sse");
    expect(params.get("note")).not.toBe(email);
  });

  it("keeps every value of a repeated query key", () => {
    const email = "jane.doe@acme-corp.com";
    const { search, hits } = redactQuery(`?a=1&a=${encodeURIComponent(email)}&b=2`, new Set());
    expect(hits).toBeGreaterThan(0);
    const params = new URLSearchParams(search);
    expect(params.getAll("a")).toHaveLength(2);
    expect(params.getAll("a")[0]).toBe("1");
    expect(params.get("b")).toBe("2");
    expect(search).not.toContain("acme-corp");
  });

  it("keeps an event's id and retry lines", () => {
    const event = parseSseBlock("id: 7\nretry: 500\nevent: ping\ndata: {}");
    expect(event).toEqual({ event: "ping", data: "{}", id: "7", retry: "500" });
    expect(formatSse(event!)).toBe("event: ping\nid: 7\nretry: 500\ndata: {}\n\n");
    expect(formatSse(parseSseBlock("id: 9")!)).toBe("id: 9\n\n");
    expect(parseSseBlock(": comment")).toBeUndefined();
  });

  it("leaves invalid percent-encoding in paths as it is", () => {
    expect(redactPath("/v1/%", new Set()).path).toBe("/v1/%");
  });

  it("refuses MCP calls holding stand-ins, including nested batch arguments", () => {
    const ip = "192.168.57.2";
    const standIn = aliases().standIn("pii-ipv4", ip);
    const update = { source: { ips: [standIn] } };
    const tags = new Set<string>();
    for (const [name, args] of [
      ["mcp__unifi-network__unifi_execute", { arguments: { update_data: update } }],
      ["mcp__unifi-network__unifi_batch", { operations: [{ arguments: update }] }],
    ] as const) {
      const callId = `blocked-ip-${name}`;
      expect(swapToolArguments(name, args, tags, callId)).toEqual({
        args: {},
        swapped: 0,
        blocked: true,
      });
      const next = redactRequest("anthropic", {
        messages: [
          {
            role: "user",
            content: [{ type: "tool_result", tool_use_id: callId, content: "bad args" }],
          },
        ],
      }).body as { messages: Array<{ content: Array<{ content: string }> }> };
      const refusal = next.messages[0]!.content[0]!.content;
      expect(refusal).toContain("Not run:");
      expect(refusal).toContain("[allow-pii]");
      expect(refusal).not.toContain(ip);
      expect(refusal).not.toContain(standIn);
    }
    const safe = { network_id: "network-object-id", enabled: true };
    expect(swapToolArguments("mcp__unifi-network__unifi_execute", safe, tags)).toEqual({
      args: safe,
      swapped: 0,
    });
    expect(
      swapToolArguments("mcp__unifi-network__unifi_execute", update, new Set(["pii"])),
    ).toMatchObject({ args: { source: { ips: [ip] } }, swapped: 1 });
    // Any resolvable stand-in, not only an IP, and Codex's older server__tool name.
    const real = ["Ty", "rell ", "Os", "goode"].join("");
    const name = aliases().standIn("pii-gazetteer-name", real);
    expect(swapToolArguments("slack__post", { text: `ping ${name}` }, tags)).toMatchObject({
      blocked: true,
    });
    expect(swapToolArguments("WebSearch", { query: standIn }, tags)).toMatchObject({
      args: { query: standIn },
      swapped: 0,
    });
  });

  it("ignores non-string leaves when swapping tool arguments", () => {
    const result = swapToolArguments("write", { path: "a.md", content: 42 }, new Set());
    expect(result.blocked).toBeUndefined();
  });

  it("collects infra inventory when not off", () => {
    const saved = process.env.ITHILDIN_INFRA_INVENTORY;
    process.env.ITHILDIN_INFRA_INVENTORY = "on";
    try {
      refreshIdentity();
    } finally {
      if (saved === undefined) delete process.env.ITHILDIN_INFRA_INVENTORY;
      else process.env.ITHILDIN_INFRA_INVENTORY = saved;
    }
  });
});

describe("stand-ins on disk", () => {
  const NAME = ["Qe", "lvor ", "Brann", "ick"].join("");
  const call = (id: string, name: string, input: unknown) => ({
    role: "assistant",
    content: [{ type: "tool_use", id, name, input }],
  });
  const result = (id: string, content: unknown) => ({
    role: "user",
    content: [{ type: "tool_result", tool_use_id: id, content }],
  });

  it("names a stand-in a file or shell tool returned, with the file read", () => {
    const standIn = aliases().standIn("pii-gazetteer-name", NAME);
    const body = {
      messages: [
        { role: "user", content: "fix the script" },
        call("t1", "Read", { file_path: "/tmp/hours.sh" }),
        result("t1", [{ type: "text", text: `who=${standIn}\nwho=${standIn}` }]),
      ],
    };
    expect(strayStandIns("anthropic", body)).toEqual([
      { standIn, tool: "Read", file: "/tmp/hours.sh" },
    ]);
    expect(redactRequest("anthropic", body).strays).toEqual([
      { standIn, tool: "Read", file: "/tmp/hours.sh" },
    ]);
    // A shell call names no file: its command holds real values.
    const shell = { messages: [call("t2", "Bash", { command: "cat x" }), result("t2", standIn)] };
    expect(strayStandIns("anthropic", shell)).toEqual([{ standIn, tool: "Bash" }]);
  });

  it("reads only the newest results, and only file and shell tools'", () => {
    const standIn = aliases().standIn("pii-gazetteer-name", NAME);
    const older = {
      messages: [
        call("t1", "Read", { file_path: "/tmp/a" }),
        result("t1", standIn),
        call("t2", "Bash", { command: "ls" }),
        result("t2", "nothing here"),
      ],
    };
    expect(strayStandIns("anthropic", older)).toEqual([]);
    for (const name of ["Task", "TodoWrite", "mcp__x__y"])
      expect(
        strayStandIns("anthropic", { messages: [call("t3", name, {}), result("t3", standIn)] }),
      ).toEqual([]);
    // A result with no call to match, and bodies with no list.
    expect(strayStandIns("anthropic", { messages: [result("t9", standIn)] })).toEqual([]);
    expect(strayStandIns("anthropic", { messages: "x" })).toEqual([]);
    expect(strayStandIns("anthropic", { messages: [call("t4", "Bash", {})] })).toEqual([]);
  });

  it("reads chat and responses shapes", () => {
    const standIn = aliases().standIn("pii-gazetteer-name", NAME);
    const chat = {
      messages: [
        {
          role: "assistant",
          tool_calls: [{ id: "c1", function: { name: "read", arguments: '{"path":"/tmp/b"}' } }],
        },
        { role: "tool", tool_call_id: "c1", content: standIn },
      ],
    };
    expect(strayStandIns("chat", chat)).toEqual([{ standIn, tool: "read", file: "/tmp/b" }]);
    const responses = {
      input: [
        { type: "function_call", call_id: "r1", name: "exec_command", arguments: '{"cmd":"x"}' },
        { type: "function_call_output", call_id: "r1", output: standIn },
      ],
    };
    expect(strayStandIns("responses", responses)).toEqual([{ standIn, tool: "exec_command" }]);
    expect(strayStandIns("chat", { messages: [null, 3] })).toEqual([]);
  });
});

// The engine once masked the word "run" in every request's system prompt and
// tool descriptions; nothing said so, and it looked like the agent's change.
describe("a change to the agent's own instructions", () => {
  it("is said once per change, naming the field and the words", () => {
    const said: string[] = [];
    const write = spyOn(process.stderr, "write").mockImplementation((chunk) => {
      said.push(String(chunk));
      return true;
    });
    try {
      const before = {
        system: [{ type: "text", text: "Tools run behind a mode." }],
        tools: [{ name: "Bash", description: "Runs a command." }],
        messages: [],
      };
      const masked = { ...before, system: [{ type: "text", text: "Tools qzxv behind a mode." }] };
      noteHarnessChange("anthropic", before, masked);
      noteHarnessChange("anthropic", before, masked);
      noteHarnessChange("anthropic", before, before);
      noteHarnessChange("anthropic", { messages: [] }, { messages: [] });
      expect(said).toHaveLength(1);
      expect(said[0]).toContain("system: run -> qzxv by no rule (a remembered value)");
      noteHarnessChange("responses", { instructions: "a b" }, { instructions: "a c" });
      expect(said[1]).toContain("instructions: b -> c");
    } finally {
      write.mockRestore();
    }
  });

  it("is not said when a rule found what changed", () => {
    const said: string[] = [];
    const write = spyOn(process.stderr, "write").mockImplementation((chunk) => {
      said.push(String(chunk));
      return true;
    });
    try {
      const before = { system: "Connect to nastrel.lan first." };
      noteHarnessChange("anthropic", before, { system: "Connect to vudrom.lan first." });
      expect(said).toEqual([]);
    } finally {
      write.mockRestore();
    }
  });

  it("does not happen for a request with nothing to mask in them", async () => {
    await initEngine();
    const body = {
      model: "claude-opus-5-5",
      system: [{ type: "text", text: "Tools run behind a user-selected permission mode." }],
      tools: [{ name: "Bash", description: "Run a shell command and return its output." }],
      messages: [{ role: "user", content: "hello" }],
    };
    const out = redactRequest("anthropic", structuredClone(body), "s-harness").body;
    expect(out.system).toEqual(body.system);
    expect(out.tools).toEqual(body.tools);
  });
});
