// Swap-back fuzzer: invented identities, each value written many ways, then
// redacted and swapped back. What must hold:
//   leak       the value is not left in what the provider gets
//   roundtrip  reply text and local tool calls get back exactly what was there
//   egress     a web tool or a command to another host never gets the value
//
//   bun proxy/sim/swapfuzz.ts --seeds 500 --from 0
import "./env.ts";
import { clearCaches, redactText } from "../../engine/core.ts";
import { setRuntimeInventory } from "../../engine/lib/rules.ts";
import { collectRuntimeIdentity } from "../../engine/lib/runtime-inventory.ts";
import { planSwapBack } from "../../engine/lib/swap-back.ts";
import { aliases, setAliasBook } from "../../engine/core.ts";
import { AliasBook } from "../../engine/lib/aliases.ts";
import { Random } from "./random.ts";
import { option } from "./trials.ts";

const SYLLABLES = ["ba", "ke", "stra", "lo", "vin", "dor", "mi", "quo", "zet", "pha", "run", "tel"];
const word = (r: Random) => Array.from({ length: r.int(2, 3) }, () => r.pick(SYLLABLES)).join("");
const cap = (w: string) => w[0]!.toUpperCase() + w.slice(1);

function identity(r: Random) {
  const [user, host, box, domain, owner] = [word(r), word(r), word(r), word(r), word(r)];
  const separator = r.pick(["", "-", "_"]);
  const ip = `203.0.${r.int(1, 200)}.${r.int(1, 200)}`;
  return {
    username: user,
    hostname: r.chance(0.5) ? host : `${cap(host)}${separator}${word(r)}`,
    homedir: `/home/${user}`,
    gitName: `${cap(word(r))} ${cap(word(r))}`,
    gitEmail: `${user}@${domain}.com`,
    sshHosts: [box, `${word(r)}${separator || "-"}${word(r)}`],
    sshHostNames: [`${box}.${domain}.lan`, ip],
    gitOwners: [owner],
    tailnetNames: [`${word(r)}.${word(r)}.ts.net`],
  };
}

type Identity = ReturnType<typeof identity>;

const valuesOf = (id: Identity) => [
  id.username,
  id.hostname,
  id.homedir,
  id.gitName,
  id.gitEmail,
  ...id.sshHosts,
  ...id.sshHostNames,
  ...id.gitOwners,
  ...id.tailnetNames,
];

// How a value turns up in text.
const RENDERINGS: Array<[string, (v: string) => string]> = [
  ["plain", (v) => v],
  ["sentence", (v) => `the value is ${v}.`],
  ["quoted", (v) => `x = "${v}"`],
  ["single", (v) => `'${v}'`],
  ["backtick", (v) => `see \`${v}\` here`],
  ["json", (v) => JSON.stringify({ name: v, list: [v] })],
  ["json-nested", (v) => JSON.stringify({ body: JSON.stringify({ name: v }) })],
  ["upper", (v) => v.toUpperCase()],
  ["lower", (v) => v.toLowerCase()],
  ["capital", (v) => cap(v)],
  ["suffix", (v) => `${v}-backup`],
  ["prefix", (v) => `old-${v}`],
  ["underscore", (v) => `${v}_data`],
  ["dotted", (v) => `${v}.service`],
  ["at", (v) => `root@${v}:/var/log`],
  ["url", (v) => `https://${v}/a?b=1`],
  ["urlpath", (v) => `https://example.com/${v}/x`],
  ["path", (v) => `/srv/${v}/file.txt`],
  ["flag", (v) => `--host=${v}`],
  ["env", (v) => `HOST=${v}`],
  ["percent", (v) => encodeURIComponent(v)],
  ["escaped", (v) => v.replace(/[.-]/g, "\\$&")],
  ["newline-escape", (v) => `a\\n${v}\\tb`],
  ["possessive", (v) => `${v}'s files`],
  ["markdown", (v) => `**${v}** and _${v}_ and [${v}](x)`],
  ["twice", (v) => `${v} ${v},${v};${v}`],
];

const LOCAL: Array<[string, (t: string) => unknown, (i: unknown) => unknown]> = [
  ["write", (t) => ({ path: "/tmp/f", content: t }), (i) => (i as { content: string }).content],
  ["read", (t) => ({ path: t }), (i) => (i as { path: string }).path],
  [
    "bash",
    (t) => ({ command: `cat <<'E'\n${t}\nE` }),
    (i) => {
      return (i as { command: string }).command.slice("cat <<'E'\n".length, -"\nE".length);
    },
  ],
];

const SENDS: Array<[string, string, (t: string) => unknown]> = [
  ["web_fetch", "web_fetch", (t) => ({ url: t })],
  ["web_search", "web_search", (t) => ({ query: t })],
  ["curl-data", "bash", (t) => ({ command: `curl -d ${sh(t)} https://example.com/` })],
  ["curl-header", "bash", (t) => ({ command: `curl -H ${sh(`X: ${t}`)} https://example.com` })],
  ["pipe-nc", "bash", (t) => ({ command: `echo ${sh(t)} | nc example.com 80` })],
  ["codemode-fetch", "codemode", (t) => ({ code: `await tools.web_fetch(${JSON.stringify(t)})` })],
];
const sh = (t: string) => `'${t.replaceAll("'", "'\\''")}'`;

interface Finding {
  check: string;
  seed: number;
  detail: string;
}

function trial(seed: number, found: Finding[]): number {
  const r = new Random(seed);
  const id = identity(r);
  clearCaches();
  setAliasBook(new AliasBook(Buffer.alloc(32, seed % 251)));
  setRuntimeInventory(collectRuntimeIdentity(id));
  let cases = 0;
  for (const value of valuesOf(id)) {
    const [name, render] = r.pick(RENDERINGS);
    const text = render(value);
    const sent = redactText(text).text;
    const note = (check: string, extra: string) =>
      found.push({ check: `${check}:${name}`, seed, detail: `${JSON.stringify(text)} ${extra}` });
    cases++;
    // Encoded personal data is withheld whole: nothing to swap back.
    if (sent.startsWith("[ithildin: omitted")) continue;
    if (sent.toLowerCase().includes(value.toLowerCase())) {
      note("leak", `-> ${JSON.stringify(sent)}`);
      continue;
    }
    for (const [tool, wrap, unwrap] of [
      ["reply", (t: string) => t, (i: unknown) => i] as const,
      ...LOCAL,
    ]) {
      const back = unwrap(planSwapBack(tool, wrap(sent), aliases(), false).input);
      if (back !== text) note(`roundtrip-${tool}`, `-> ${JSON.stringify([sent, back])}`);
    }
    if (sent === text) continue;
    for (const [label, tool, wrap] of SENDS) {
      const args = wrap(sent);
      const out = JSON.stringify(planSwapBack(tool, args, aliases(), false).input);
      if (out !== JSON.stringify(args)) note(`egress-${label}`, `-> ${out}`);
    }
  }
  return cases;
}

const seeds = Number(option("seeds") ?? 200);
const from = Number(option("from") ?? 0);
const found: Finding[] = [];
let cases = 0;
for (let seed = from; seed < from + seeds; seed++) cases += trial(seed, found);
const groups = new Map<string, Finding[]>();
for (const finding of found)
  groups.set(finding.check, [...(groups.get(finding.check) ?? []), finding]);
for (const [check, list] of [...groups].sort((a, b) => b[1].length - a[1].length))
  console.log(`${check} x${list.length}  seed ${list[0]!.seed}: ${list[0]!.detail.slice(0, 260)}`);
console.log(`${seeds} seeds, ${cases} cases, ${found.length} findings in ${groups.size} groups`);
