// Tool calls of the Responses API that are item types of their own: the input
// is a structure, not `arguments`. Their shape is known here alone, for the
// reply (streams.ts) and for the history that comes back (redact.ts).

type Fields = Record<string, unknown>;

// The field that holds each type's input.
export const HOST_CALLS: Record<string, "action" | "operation"> = {
  local_shell_call: "action",
  shell_call: "action",
  apply_patch_call: "operation",
};

// A host call as the guards read any other. A shell call's commands are judged
// as one script, so a secret read in one and sent by the next is still seen.
export function hostCall(item: Fields): { name: string; input: unknown } | undefined {
  const type = String(item.type);
  const key = Object.hasOwn(HOST_CALLS, type) ? HOST_CALLS[type] : undefined;
  const input = key && (item[key] as Fields | undefined);
  if (!input || typeof input !== "object") return undefined;
  if (type === "apply_patch_call") return { name: "apply_patch", input };
  return type === "shell_call" && Array.isArray(input.commands)
    ? { name: "shell", input: { command: input.commands.join("\n") } }
    : { name: "shell", input };
}

// A host call's input with nothing to run, in the shape the client parses.
export function emptied(type: string, input: Fields): Fields {
  if (type === "shell_call") return { ...input, commands: [] };
  if (type === "apply_patch_call") return { type: input.type, path: "", diff: "" };
  return { type: input.type, command: [] };
}

const RESULTS = new Set([
  "function_call_output",
  "custom_tool_call_output",
  "local_shell_call_output",
  "shell_call_output",
  "apply_patch_call_output",
]);

const NO_OUTPUT = { stdout: "", stderr: "", outcome: { type: "exit", exit_code: 1 } };

// A Responses item with its tool output passed through `map`, or undefined
// when it is not a tool result. shell_call_output is a list with a stdout and
// a stderr per command; the others hold their text directly.
export function mapResponsesResult(
  item: Fields,
  map: (id: unknown, output: unknown) => unknown,
): Fields | undefined {
  if (!RESULTS.has(String(item.type))) return undefined;
  const id = item.call_id ?? item.id;
  if (item.type !== "shell_call_output" || !Array.isArray(item.output))
    return { ...item, output: map(id, item.output) };
  const chunks = (item.output.length > 0 ? item.output : [NO_OUTPUT]) as Fields[];
  const output = chunks.map((chunk) => ({
    ...chunk,
    stdout: map(id, chunk?.stdout),
    stderr: chunk?.stderr ? map(id, chunk.stderr) : chunk?.stderr,
  }));
  return { ...item, output };
}
