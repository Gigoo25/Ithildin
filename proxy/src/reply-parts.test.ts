import { describe, expect, it } from "bun:test";
import { partsOfBody, partsOfEvent } from "./reply-parts.ts";

const data = (value: unknown) => JSON.stringify(value);
const call = (name: string, text: string, key?: string) => ({
  kind: "tool" as const,
  text,
  ...(name ? { name } : {}),
  ...(key ? { key } : {}),
});

describe("the text and calls in a reply", () => {
  it("reads Anthropic's blocks and deltas", () => {
    const start = (block: unknown) =>
      partsOfEvent(
        "anthropic",
        data({ type: "content_block_start", index: 1, content_block: block }),
      );
    const delta = (value: unknown) =>
      partsOfEvent("anthropic", data({ type: "content_block_delta", index: 1, delta: value }));
    expect(start({ type: "text", text: "" })).toEqual([]);
    expect(start({ type: "thinking", thinking: "" })).toEqual([]);
    expect(start({ type: "tool_use", name: "Bash", input: {} })).toEqual([call("Bash", "", "b1")]);
    expect(delta({ type: "text_delta", text: "hi" })).toEqual([
      { kind: "text", text: "hi", key: "b1" },
    ]);
    expect(delta({ type: "input_json_delta", partial_json: '{"a' })).toEqual([
      call("", '{"a', "b1"),
    ]);
    expect(delta({ type: "thinking_delta", thinking: "hm" })).toEqual([]);
    expect(partsOfEvent("anthropic", data({ type: "message_stop" }))).toEqual([]);
    const content = [
      { type: "text", text: "hi" },
      { type: "tool_use", name: "Bash", input: { a: 1 } },
    ];
    expect(partsOfBody("anthropic", { content })).toEqual([
      { kind: "text", text: "hi", key: "b0" },
      call("Bash", '{"a":1}', "b1"),
    ]);
  });

  it("reads Chat's deltas and messages", () => {
    const tool_calls = [{ index: 2, function: { name: "Bash", arguments: "{" } }];
    const parts = [{ kind: "text" as const, text: "hi" }, call("Bash", "{", "c2")];
    const said = { content: "hi", tool_calls };
    expect(partsOfEvent("chat", data({ choices: [{ delta: said }] }))).toEqual(parts);
    expect(partsOfBody("chat", { choices: [{ message: said }] })).toEqual(parts);
  });

  it("reads Responses' items and deltas", () => {
    const event = (value: object) => partsOfEvent("responses", data({ output_index: 0, ...value }));
    const item = { type: "function_call", name: "Bash", arguments: "" };
    expect(event({ type: "response.output_item.added", item })).toEqual([call("Bash", "", "o0")]);
    expect(event({ type: "response.function_call_arguments.delta", delta: "{" })).toEqual([
      call("", "{", "o0"),
    ]);
    expect(event({ type: "response.output_text.delta", delta: "hi" })).toEqual([
      { kind: "text", text: "hi", key: "o0" },
    ]);
    expect(event({ type: "response.completed" })).toEqual([]);
    const output = [
      { type: "message", content: [{ type: "output_text", text: "hi" }] },
      { type: "custom_tool_call", name: "patch", input: "x" },
      { type: "reasoning" },
    ];
    expect(partsOfBody("responses", { output })).toEqual([
      { kind: "text", text: "hi", key: "o0" },
      call("patch", "x", "o1"),
    ]);
  });

  it("reads Gemini's parts, and nothing from what is not JSON", () => {
    const parts = [
      { text: "hm", thought: true },
      { text: "hi" },
      { functionCall: { name: "bash", args: { a: 1 } } },
    ];
    const body = { candidates: [{ content: { parts } }] };
    const read = [{ kind: "text" as const, text: "hi" }, call("bash", '{"a":1}')];
    expect(partsOfEvent("gemini", data(body))).toEqual(read);
    expect(partsOfBody("gemini", body)).toEqual(read);
    expect(partsOfEvent("chat", "[DONE]")).toEqual([]);
  });
});
