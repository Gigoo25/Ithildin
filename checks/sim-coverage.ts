// What the simulated sessions run, so a feature the sim never reaches does not
// go unnoticed. A file has to be FLOOR% run by it, or be listed below with the
// little it does reach today; a new file is held to FLOOR.
//
//   bun checks/sim-coverage.ts <lcov.info>
import { readFileSync } from "node:fs";
import { parseLcov } from "./coverage.ts";

const FLOOR = 50;
const TOTAL_MIN = 80;
// Gaps in the sim, not targets: raise one when the sim learns to reach it.
// Figures are the Bun of the flake's: another version counts lines differently.
const GAPS: Record<string, number> = {
  "src/crush.ts": 0,
  "src/misses.ts": 7,
  "src/mark.ts": 11,
  "src/scan-pool.ts": 16,
  "engine/lib/validators.ts": 33,
  "engine/lib/cookies.ts": 33,
  "src/agents.ts": 37,
  "src/policy.ts": 37,
  "src/requests.ts": 39,
  "src/nested.ts": 39,
  "src/retrieve.ts": 40,
  "engine/lib/redaction-audit.ts": 42,
};
const SOURCE = /(^|\/)(src|engine)\//;

const report = process.argv[2];
if (!report) throw new Error("usage: bun checks/sim-coverage.ts <lcov.info>");

const found: string[] = [];
let lines = 0;
let hit = 0;
for (const [file, counts] of parseLcov(readFileSync(report, "utf8"))) {
  if (!SOURCE.test(file) || counts.lines === 0) continue;
  lines += counts.lines;
  hit += counts.linesHit;
  const pct = (100 * counts.linesHit) / counts.lines;
  const name = file.replace(/^(\.\.\/)+/, "");
  const floor = GAPS[name] ?? FLOOR;
  if (pct < floor) found.push(`${name}: the sim runs ${pct.toFixed(1)}% < ${floor}%`);
}
const total = lines === 0 ? 0 : (100 * hit) / lines;
if (total < TOTAL_MIN) found.push(`total: the sim runs ${total.toFixed(1)}% < ${TOTAL_MIN}%`);
console.error(`sim runs ${hit}/${lines} source lines = ${total.toFixed(1)}%`);
for (const line of found) console.error(line);
process.exit(found.length === 0 ? 0 : 1);
