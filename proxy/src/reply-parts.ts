// What a model's reply says as it streams, for the dashboard to show live: its
// text and its tool calls. Its thinking is read in thinking.ts. Read before the
// stand-ins are swapped back, so the page shows what the provider wrote.

import type { Format } from "./redact.ts";

export type PartKind = "thinking" | "text" | "tool";

export interface ReplyPart {
  kind: PartKind;
  text: string;
  name?: string;
  // Which block or call of the reply it is, for calls written side by side.
  key?: string;
}

type Fields = Record<string, unknown>;
const record = (value: unknown): Fields =>
  value && typeof value === "object" && !Array.isArray(value) ? (value as Fields) : {};
const list = (value: unknown): Fields[] => (Array.isArray(value) ? value.map(record) : []);
const text = (value: unknown): string => (typeof value === "string" ? value : "");
// Arguments come as JSON text or, from some servers, as the object itself.
const input = (value: unknown): string =>
  typeof value === "string" ? value : value === undefined ? "" : JSON.stringify(value);

const said = (more: unknown, key?: string): ReplyPart[] =>
  text(more) === "" ? [] : [{ kind: "text", text: text(more), ...(key ? { key } : {}) }];
const called = (name: unknown, args: unknown, key?: string): ReplyPart => ({
  kind: "tool",
  text: input(args),
  ...(text(name) ? { name: text(name) } : {}),
  ...(key ? { key } : {}),
});

function anthropicBlock(block: Fields, key: string): ReplyPart[] {
  if (block.type === "text") return said(block.text, key);
  if (block.type !== "tool_use" && block.type !== "server_tool_use") return [];
  // A stream opens a call with an empty input and sends the rest in deltas.
  const empty = Object.keys(record(block.input)).length === 0;
  return [called(block.name, empty ? "" : block.input, key)];
}

function anthropicEvent(data: Fields): ReplyPart[] {
  const key = `b${data.index}`;
  if (data.type === "content_block_start") return anthropicBlock(record(data.content_block), key);
  if (data.type !== "content_block_delta") return [];
  const delta = record(data.delta);
  if (delta.type === "text_delta") return said(delta.text, key);
  return delta.type === "input_json_delta" ? [called("", delta.partial_json, key)] : [];
}

// A choice's delta in a stream, or its message in a whole reply.
function chatParts(data: Fields): ReplyPart[] {
  return list(data.choices).flatMap((choice) => {
    const message = record(choice.delta ?? choice.message);
    const calls = list(message.tool_calls).map((call, i) => {
      const { name, arguments: args } = record(call.function);
      return called(name, args ?? "", `c${call.index ?? i}`);
    });
    return [...said(message.content), ...calls];
  });
}

const ARGUMENT_DELTAS = new Set([
  "response.function_call_arguments.delta",
  "response.custom_tool_call_input.delta",
]);

function responsesItem(item: Fields, key: string): ReplyPart[] {
  if (item.type === "function_call") return [called(item.name, item.arguments ?? "", key)];
  if (item.type === "custom_tool_call") return [called(item.name, item.input ?? "", key)];
  return item.type === "message" ? list(item.content).flatMap((part) => said(part.text, key)) : [];
}

function responsesEvent(data: Fields): ReplyPart[] {
  const key = `o${data.output_index}`;
  if (data.type === "response.output_item.added") return responsesItem(record(data.item), key);
  if (data.type === "response.output_text.delta") return said(data.delta, key);
  return ARGUMENT_DELTAS.has(text(data.type)) ? [called("", data.delta, key)] : [];
}

// Gemini sends each call whole, in an event or a whole reply alike.
function geminiParts(data: Fields): ReplyPart[] {
  return list(data.candidates)
    .flatMap((candidate) => list(record(candidate.content).parts))
    .filter((part) => part.thought !== true)
    .flatMap((part) => {
      const call = record(part.functionCall);
      return part.functionCall ? [called(call.name, call.args)] : said(part.text);
    });
}

// The text and calls one stream event adds.
export function partsOfEvent(format: Format, data: string): ReplyPart[] {
  let parsed: Fields;
  try {
    parsed = record(JSON.parse(data));
  } catch {
    return [];
  }
  if (format === "anthropic") return anthropicEvent(parsed);
  if (format === "chat") return chatParts(parsed);
  return format === "gemini" ? geminiParts(parsed) : responsesEvent(parsed);
}

// The text and calls of a whole (non-streamed) reply.
export function partsOfBody(format: Format, body: Fields): ReplyPart[] {
  if (format === "anthropic")
    return list(body.content).flatMap((block, i) => anthropicBlock(block, `b${i}`));
  if (format === "chat") return chatParts(body);
  if (format === "gemini") return geminiParts(body);
  return list(body.output).flatMap((item, i) => responsesItem(item, `o${i}`));
}
