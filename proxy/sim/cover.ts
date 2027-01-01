// The loop sim as one test, for the sim-coverage check: which source a
// simulated session runs. Not named *.test.ts, so `bun test` leaves it out.
//
//   cd proxy && bun test ./sim/cover.ts --coverage
import "./env.ts";
import { test } from "bun:test";

const { recordSession, replayTape } = await import("./loop.ts");

test("sim sessions", async () => {
  for (const format of ["anthropic", "responses", "chat", "gemini"] as const)
    for (let seed = 1; seed <= 6; seed++) await recordSession(format, seed, 80);
  // A subagent shares its parent's session, and its prompts are read apart.
  const { tape } = await recordSession("anthropic", 7, 40);
  await replayTape(tape, 0, tape.requests.length, { seed: 50_007, at: 5, count: 30 });
}, 600_000);
