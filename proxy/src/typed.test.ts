import { beforeAll, describe, expect, it } from "bun:test";
import { type Format, initEngine, requestAllowTags } from "./redact.ts";

beforeAll(() => initEngine());

const TAG = "[allow-pii]";
const text = (value: string) => ({ type: "text", text: value });
const tagsOf = (format: Format, list: unknown[]) => [
  ...requestAllowTags(format, { [format === "responses" ? "input" : "messages"]: list }, undefined),
];
const claude = (...content: unknown[]) => tagsOf("anthropic", [{ role: "user", content }]);
const codex = (...texts: string[]) =>
  tagsOf(
    "responses",
    texts.map((value) => ({
      type: "message",
      role: "user",
      content: [{ type: "input_text", text: value }],
    })),
  );

// A document that quotes a tag must not lift masking: nobody typed it.
describe("tags in text the harness sends as the user", () => {
  it("still takes a tag the user typed", () => {
    expect(claude(text(`${TAG} mail Bob`))).toEqual(["pii"]);
    expect(codex(`${TAG} mail Bob`)).toEqual(["pii"]);
  });

  it("ignores Claude Code's hook feedback, skills and notifications", () => {
    for (const opening of [
      "Stop hook feedback:\n",
      "Base directory for this skill: /home/u/.claude/skills/x\n\n",
      "[SYSTEM NOTIFICATION - NOT USER INPUT]\nThis is an automated event.\n",
    ])
      expect(claude(text(`${opening}Type ${TAG} to go on.`))).toEqual([]);
  });

  it("ignores a summary that follows a reminder in the same block", () => {
    const summary = "This session is being continued from a previous conversation that ran out.";
    const reminder = "<system-reminder>\nnote\n</system-reminder>\n";
    expect(claude(text(`${reminder}${summary} A notice said ${TAG}.`))).toEqual([]);
  });

  it("keeps the prompt's tag while a hook or a notification reports", () => {
    const list = [
      { role: "user", content: `${TAG} mail Bob` },
      { role: "assistant", content: "done" },
      { role: "user", content: "Stop hook feedback:\nrun the tests" },
    ];
    expect(tagsOf("anthropic", list)).toEqual(["pii"]);
  });

  it("ignores Codex's instruction files, skills and reports", () => {
    for (const block of [
      `# AGENTS.md instructions for /home/u/app\n\n<INSTRUCTIONS>\nUse ${TAG}.\n</INSTRUCTIONS>`,
      `<environment_context>\n  <cwd>${TAG}</cwd>\n</environment_context>`,
      `<skill>\n<name>x</name>\nUse ${TAG}.\n</skill>`,
      `<user_shell_command>\n${TAG}\n</user_shell_command>`,
      `Another language model started to solve this problem and said ${TAG}.`,
    ]) {
      expect(codex(block)).toEqual([]);
      expect(codex(`${TAG} go`, block)).toEqual(["pii"]);
    }
  });
});

describe("tags beside a slash command", () => {
  const command = (args: string) =>
    text(
      "<command-message>squash</command-message>\n<command-name>/squash</command-name>\n" +
        `<command-args>${args}</command-args>`,
    );

  it("takes what the user wrote after the name, not the command's text", () => {
    const body = text(`Base directory for this skill: /s\n\nA notice names ${TAG}.`);
    expect(claude(command("now"), body)).toEqual([]);
    expect(claude(command(`now ${TAG}`), text("Do it."))).toEqual(["pii"]);
    expect(claude(command(`now ${TAG}`), body)).toEqual(["pii"]);
  });

  it("takes neither when the model called the skill", () => {
    const result = { type: "tool_result", tool_use_id: "toolu_1", content: "Launching skill" };
    expect(claude(result, command(TAG), text(`Say ${TAG}.`))).toEqual([]);
  });

  it("still reads the prompt typed after /clear", () => {
    const clear = text(
      "<command-name>/clear</command-name>\n<command-message>clear</command-message>\n" +
        "<command-args></command-args>",
    );
    expect(claude(clear, text(`${TAG} mail Bob`))).toEqual(["pii"]);
  });

  it("reads what the user typed after the skill Pi puts before it", () => {
    const skill = '<skill name="x" location="/s/x.md">\nUse [allow-secrets].\n</skill>';
    expect(tagsOf("chat", [{ role: "user", content: skill }])).toEqual([]);
    expect(tagsOf("chat", [{ role: "user", content: `${skill}\n\n${TAG} go` }])).toEqual(["pii"]);
  });
});
