import { beforeAll, describe, expect, it } from "bun:test";
import { initEngine, redactRequest } from "./redact.ts";
import { createRewriter, swapResponseBody, type SseEvent } from "./streams.ts";

// The edges each format's rewriter meets that the end-to-end server tests do
// not reach: events that are not JSON objects, text with no space for a long
// stretch, parts closed with no output_text.done, and a whole reply's custom
// tool calls and message text.

const EMAIL = "jane.doe@acme-corp.com";
let standIn = "";

beforeAll(() => {
  initEngine();
  const body = redactRequest("anthropic", { messages: [{ role: "user", content: EMAIL }] })
    .body as { messages: Array<{ content: string }> };
  standIn = body.messages[0]!.content;
});

const sse = (data: unknown, event?: string): SseEvent => ({
  ...(event ? { event } : {}),
  data: JSON.stringify(data),
});
const parsed = (events: SseEvent[]) => events.map((e) => JSON.parse(e.data) as Record<string, any>);

describe("every rewriter", () => {
  it("passes on an event whose data is not a JSON object", () => {
    for (const format of ["anthropic", "responses"] as const) {
      const rewriter = createRewriter(format, new Set());
      for (const data of ["[1, 2]", "null", "not json"])
        expect(rewriter.push({ data })).toEqual([{ data }]);
    }
  });
});

describe("held text", () => {
  // No space for longer than the hold allows: release all but a tail long
  // enough to hold any stand-in, rather than hold the text forever.
  it("releases a long run with no space, and still swaps what follows", () => {
    const rewriter = createRewriter("anthropic", new Set());
    rewriter.push(sse({ type: "content_block_start", index: 0, content_block: { type: "text" } }));
    const run = "x".repeat(5000);
    const delta = (text: string) =>
      sse({ type: "content_block_delta", index: 0, delta: { type: "text_delta", text } });
    const first = parsed(rewriter.push(delta(run)));
    expect(first[0]!.delta.text.length).toBeGreaterThan(0);
    expect(first[0]!.delta.text.length).toBeLessThan(run.length);
    const rest = parsed([
      ...rewriter.push(delta(` ${standIn} end`)),
      ...rewriter.push(sse({ type: "content_block_stop", index: 0 })),
    ]);
    const text = [...first, ...rest].map((d) => d.delta?.text ?? "").join("");
    expect(text).toBe(`${run} ${EMAIL} end`);
  });

  it("passes an Anthropic delta that is not text, and adds nothing to an empty block", () => {
    const rewriter = createRewriter("anthropic", new Set());
    rewriter.push(sse({ type: "content_block_start", index: 0, content_block: { type: "text" } }));
    const other = sse({
      type: "content_block_delta",
      index: 0,
      delta: { type: "citations_delta" },
    });
    expect(rewriter.push(other)).toEqual([other]);
    const stop = sse({ type: "content_block_stop", index: 0 });
    expect(rewriter.push(stop)).toEqual([stop]);
    expect(rewriter.flush()).toEqual([]);
  });

  it("swaps a Chat Completions stream's held text when it finishes", () => {
    const rewriter = createRewriter("chat", new Set());
    const chunk = (delta: Record<string, unknown>, finish: unknown = null) =>
      sse({ id: "c", choices: [{ index: 0, delta, finish_reason: finish }] });
    const out = parsed([
      ...rewriter.push(chunk({ content: `to ${standIn}` })),
      ...rewriter.push(chunk({}, "stop")),
    ]);
    expect(out.map((d) => d.choices[0].delta.content ?? "").join("")).toBe(`to ${EMAIL}`);
  });

  it("holds a multi-word stand-in split across deltas at the space between its words", () => {
    const realName = "Zqxina Velmarr";
    const masked = (
      redactRequest("anthropic", {
        messages: [{ role: "user", content: `From: ${realName}` }],
      }).body as { messages: Array<{ content: string }> }
    ).messages[0]!.content.slice("From: ".length);
    const [firstWord, secondWord] = masked.split(" ");
    expect(secondWord).toBeDefined();
    const rewriter = createRewriter("anthropic", new Set());
    rewriter.push(sse({ type: "content_block_start", index: 0, content_block: { type: "text" } }));
    const delta = (text: string) =>
      sse({ type: "content_block_delta", index: 0, delta: { type: "text_delta", text } });
    const events = parsed([
      ...rewriter.push(delta(`Hi ${firstWord} `)),
      ...rewriter.push(delta(`${secondWord}!`)),
      ...rewriter.push(sse({ type: "content_block_stop", index: 0 })),
    ]);
    const text = events.map((d) => d.delta?.text ?? "").join("");
    expect(text).toBe(`Hi ${realName}!`);
  });
});

describe("a Responses stream", () => {
  const added = (item: Record<string, unknown>) =>
    sse({ type: "response.output_item.added", output_index: 0, item });

  it("swaps a closed part's text, and passes one that is not output text", () => {
    const rewriter = createRewriter("responses", new Set());
    const done = (part: unknown) =>
      parsed(
        rewriter.push(
          sse({ type: "response.content_part.done", item_id: "m", content_index: 0, part }),
        ),
      )[0]!;
    expect(done({ type: "output_text", text: standIn }).part.text).toBe(EMAIL);
    expect(done({ type: "refusal", refusal: standIn }).part.refusal).toBe(standIn);
  });

  it("swaps a call's arguments given as an object, not a string", () => {
    const rewriter = createRewriter("responses", new Set());
    const item = { type: "function_call", id: "fc", call_id: "c1", name: "bash" };
    rewriter.push(added({ ...item, arguments: "" }));
    const out = parsed(
      rewriter.push(
        sse({
          type: "response.output_item.done",
          output_index: 0,
          item: { ...item, arguments: { command: `echo ${standIn}` } },
        }),
      ),
    );
    expect(out.at(-1)!.item.arguments).toEqual({ command: `echo ${EMAIL}` });
    expect(rewriter.swapped).toBe(1);
  });
});

describe("a whole Responses reply", () => {
  it("swaps message text and a custom tool call's input", () => {
    const body = {
      output: [
        { type: "message", content: [{ type: "output_text", text: standIn }, { type: "refusal" }] },
        { type: "custom_tool_call", call_id: "c", name: "apply_patch", input: `+ ${standIn}` },
        { type: "reasoning" },
      ],
    };
    expect(swapResponseBody("responses", body, new Set())).toBe(2);
    expect(body.output[0]!.content![0]!.text).toBe(EMAIL);
    expect(body.output[1]!.input).toBe(`+ ${EMAIL}`);
  });
});

describe("Chat tool calls with no index", () => {
  const chunk = (call: Record<string, unknown>) =>
    sse({ id: "c", choices: [{ index: 0, delta: { tool_calls: [call] } }] });
  const call = (id: string | undefined, args: string) => ({
    ...(id === undefined ? {} : { id }),
    function: { arguments: args },
  });

  // Merged into one, two parallel calls reached the client as one garbled call.
  it("keeps calls apart by id, and gives an unnamed delta to the latest", () => {
    const rewriter = createRewriter("chat", new Set());
    const out = parsed(
      [
        call("a", '{"file_path":'),
        call("b", '{"file_path":'),
        call("a", '"/tmp/a"}'),
        call(undefined, '"/tmp/b"}'),
      ].flatMap((delta) => rewriter.push(chunk(delta))),
    ).concat(parsed(rewriter.flush()));
    const calls = out.flatMap((d) => d.choices[0].delta.tool_calls as Record<string, any>[]);
    expect(calls.map((c) => c.index)).toEqual([0, 1, 0, 1, 0, 1]);
    expect(calls.slice(-2).map((c) => c.function.arguments)).toEqual([
      '{"file_path":"/tmp/a"}',
      '{"file_path":"/tmp/b"}',
    ]);
  });
});

describe("Responses shell and patch calls", () => {
  const shell = (command: string) => ({
    type: "local_shell_call",
    id: "ls",
    call_id: "c-ls",
    action: { type: "exec", command: ["bash", "-lc", command], env: {} },
  });
  const calls = (script: string) => [
    shell(script),
    { type: "shell_call", call_id: "c-sh", action: { commands: ["true", script] } },
    {
      type: "apply_patch_call",
      call_id: "c-ap",
      operation: { type: "create_file", path: "/tmp/a", diff: `+${script}` },
    },
  ];

  it("swaps them back in a whole reply", () => {
    const body = { output: calls(`echo ${standIn}`) };
    expect(swapResponseBody("responses", body, new Set())).toBe(3);
    expect(body.output).toEqual(calls(`echo ${EMAIL}`));
  });

  it("swaps them back in a stream, holding what the opening item carries", () => {
    const rewriter = createRewriter("responses", new Set());
    for (const item of calls(`echo ${standIn}`)) {
      const opened = rewriter.push(
        sse({ type: "response.output_item.added", output_index: 0, item }),
      );
      expect(opened[0]!.data).not.toContain("echo");
    }
    for (const type of ["shell_call_command", "apply_patch_call_operation_diff"])
      expect(rewriter.push(sse({ type: `response.${type}.delta`, delta: standIn }))).toEqual([]);
    const [done] = parsed(
      rewriter.push(sse({ type: "response.output_item.done", item: calls(`echo ${standIn}`)[0] })),
    );
    expect(done!.item).toEqual(shell(`echo ${EMAIL}`));
    const [completed] = parsed(
      rewriter.push(
        sse({ type: "response.completed", response: { output: calls(`echo ${standIn}`) } }),
      ),
    );
    expect(completed!.response.output).toEqual(calls(`echo ${EMAIL}`));
    // The item seen at done is not counted again in the completed reply.
    expect(rewriter.swapped).toBe(3);
  });

  it("empties a call the guard refuses, streamed or not", () => {
    const script = "echo aGk= | tr A-Za-z N-ZA-Mn-za-m";
    const emptied = [{ type: "exec", command: [] }, { commands: [] }];
    const body = { output: calls(script).slice(0, 2) };
    swapResponseBody("responses", body, new Set());
    expect(body.output.map((item) => (item as { action: unknown }).action)).toEqual(emptied);
    const [done] = parsed(
      createRewriter("responses", new Set()).push(
        sse({ type: "response.output_item.done", item: shell(script) }),
      ),
    );
    expect(done!.item.action).toEqual(emptied[0]);
    const patch = {
      type: "apply_patch_call",
      call_id: "c-git",
      operation: { type: "update_file", path: `${process.cwd()}/.git/config`, diff: "+x" },
    };
    swapResponseBody("responses", { output: [patch] }, new Set());
    expect(patch.operation).toEqual({ type: "update_file", path: "", diff: "" });
  });
});
