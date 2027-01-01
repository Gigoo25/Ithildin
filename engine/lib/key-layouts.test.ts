import { createHash } from "node:crypto";
import { describe, expect, it } from "bun:test";
import { scan } from "./rules.ts";

// Key text made here, and the markers in pieces, so no scanner takes this file
// for one that holds a key.
const digest = (seed: string) => createHash("sha512").update(seed).digest("base64");
const line = (at: number) => `${digest(`a${at}`)}${digest(`b${at}`)}`.replace(/[=]/g, "");
const BODY = [
  line(1).slice(0, 64),
  line(2).slice(0, 64),
  line(3).slice(0, 64),
  `${line(4).slice(0, 27)}=`,
];
const marker = (edge: string, kind = "") => `-----${edge} ${kind}PRIVATE ${"KEY"}-----`;
const PEM = [marker("BEGIN"), ...BODY, marker("END")];
const PPK = [
  `PuTTY-User-Key-File-${3}: ssh-ed25519`,
  "Encryption: none",
  "Comment: laptop",
  "Public-Lines: 1",
  BODY[0]!,
  "Private-Lines: 3",
  ...BODY.slice(1),
  `Private-MAC: ${createHash("sha256").update("mac").digest("hex")}`,
];

type Print = (lines: string[]) => string;
const each =
  (print: (text: string, at: number) => string, join = "\n"): Print =>
  (lines) =>
    lines.map(print).join(join);
const pad = (at: number) => String(at + 1).padStart(6);

// How tools, editors and source files show a file's lines.
const LAYOUTS: Record<string, Print> = {
  plain: each((text) => text),
  indented: each((text) => `    ${text}`),
  escaped: each((text) => text, "\\n"),
  "numbered, arrow": each((text, at) => `${pad(at)}→${text}`),
  "numbered, tab": each((text, at) => `${at + 1}\t${text}`),
  "numbered, tab, in YAML": each((text, at) => `${at + 1}\t    ${text}`),
  "numbered, tab, CRLF": each((text, at) => `${at + 1}\t${text}`, "\r\n"),
  "numbered, all escaped": each((text, at) => `${at + 1}\\t${text}`, "\\n"),
  "numbered, spaces": each((text, at) => `${pad(at)}  ${text}`),
  "numbered, colon": each((text, at) => `${at + 1}:${text}`),
  "numbered, box": each((text, at) => `${pad(at)} │ ${text}`),
  "numbered, bar": each((text, at) => `${pad(at)} | ${text}`),
  "numbered diff": each((text, at) => `${at + 1}\t+${text}`),
  "named and numbered": each((text, at) => `deploy.yaml:${at + 1}:    ${text}`),
  "named, with context": each((text, at) => `conf/site.txt${at ? "-" : ":"}${text}`),
  "named, numbered, with context": each(
    (text, at) => `conf/site.txt${at ? `-${at + 1}-` : ":1:"}${text}`,
  ),
  diff: each((text) => `+${text}`),
  "hash comment": each((text) => `# ${text}`),
  "slash comment": each((text) => `// ${text}`),
  "star comment": each((text) => ` * ${text}`),
  quoted: each((text) => `> ${text}`),
  "joined literals": each((text) => `  "${text}\\n" +`),
  "numbered literals": each((text, at) => `${at + 1}\t  "${text}\\n" +`),
  "bytes literals": each((text) => `    b"${text}\\n"`),
  "array of lines": each((text) => `  '${text}',`),
  "continued lines": each((text) => `${text}\\n\\`),
  "container log": each((text) => `web-1  | ${text}`),
  "system log": each((text) => `Jan 01 09:00:00 host app[12]: ${text}`),
};

// What is left of a text once every match of one rule is taken out.
function without(text: string, ruleId: string): string {
  let rest = text;
  const found = scan(text).filter((finding) => finding.ruleId === ruleId);
  for (const { start, end } of found.sort((a, b) => b.start - a.start))
    rest = rest.slice(0, start) + rest.slice(end);
  return rest;
}

describe("a private key in the layouts tools print", () => {
  for (const [name, print] of Object.entries(LAYOUTS)) {
    it(name, () => {
      for (const [lines, ruleId] of [
        [PEM, "private-key"],
        [PPK, "putty-private-key"],
      ] as const) {
        const rest = without(`first\n${print(lines)}\nthen the rest of it`, ruleId);
        const sent = lines.filter(
          (text) => BODY.includes(text) && rest.includes(text.slice(0, 20)),
        );
        expect([ruleId, sent.length]).toEqual([ruleId, 0]);
        expect(rest).toContain("then the rest of it");
      }
    });
  }

  it("ends at its end marker", () => {
    const id = digest("client").replace(/\W/g, "").slice(0, 60);
    for (const text of [
      JSON.stringify({ private_key: `${PEM.join("\n")}\n`, client: id }),
      `const key = "${PEM.join("\\n")}", client = "${id}";`,
      `${PEM.join("\n")} ${id}`,
    ])
      expect(without(text, "private-key")).toContain(id);
  });

  it("takes only the marker where code names one", () => {
    for (const after of [
      `"\nfi\n`,
      `")\n  end\n`,
      `";\nconst total = count;\n`,
      `",\n  total,\n`,
      `" in text:\n    return\n`,
    ]) {
      const rest = without(`if "${PEM[0]}${after}`, "private-key");
      expect(rest).toBe(`if "${after}`);
    }
  });

  it("stays quick on long runs after a marker", () => {
    for (const fill of [
      "a",
      "1",
      "a-",
      "1-",
      "1 ",
      " ",
      "\n",
      "a:\n",
      "\\",
      "# ",
      '"\\n" +\n',
      "> > ",
    ]) {
      const text = `${PEM[0]}\n${fill.repeat(100_000 / fill.length)}!`;
      const started = performance.now();
      scan(text, new Set(["secret"] as const));
      expect([fill, performance.now() - started < 2_000]).toEqual([fill, true]);
    }
  });
});
