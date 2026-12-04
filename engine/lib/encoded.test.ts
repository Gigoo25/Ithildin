import { afterEach, describe, expect, it } from "bun:test";
import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { redactText } from "../core.ts";
import { base64Wrapped, hexdumpC, odX, xxd, xxdPlain } from "./encoded-fixtures.ts";
import { encodedBlocks, redactCopies, rot13, spellsValue } from "./encoded.ts";
import { setRuntimeInventory } from "./rules.ts";
import { collectRuntimeIdentity } from "./runtime-inventory.ts";

const HOST = "ZQXLAB-KWVRT7";
const file = Buffer.from(
  `{"host":"${HOST}","port":22,"note":"enough text for several rows of dump output"}\n`,
);

afterEach(() => setRuntimeInventory([]));

describe("encoded copies of a value", () => {
  for (const [name, dump] of [
    ["xxd", xxd],
    ["hexdump -C", hexdumpC],
    ["od -x", odX],
    ["base64", base64Wrapped],
    ["xxd -p", xxdPlain],
  ] as const) {
    it(`withholds ${name} output that holds an inventory value`, () => {
      setRuntimeInventory(collectRuntimeIdentity({ hostname: HOST }));
      const text = `$ ${name} config.json\n${dump(file)}done\n`;
      const out = redactText(text).text;
      expect(out).toContain("encoded data holding personal data");
      expect(out).not.toContain(dump(file).split("\n")[0]!);
      expect(out.startsWith(`$ ${name} config.json\n`)).toBe(true);
      expect(out.endsWith("done\n")).toBe(true);
    });
  }

  it("passes encoded data through when it holds nothing", () => {
    setRuntimeInventory(collectRuntimeIdentity({ hostname: HOST }));
    const plain = Buffer.from("just an ordinary configuration line, nothing private in it\n");
    for (const dump of [xxd, hexdumpC, odX, base64Wrapped, xxdPlain]) {
      const text = dump(plain);
      expect(redactText(text).text).not.toContain("encoded data holding");
    }
  });

  it("leaves hashes, store paths and identifiers alone", () => {
    const text = [
      createHash("sha256").update("x").digest("hex"),
      createHash("sha1").update("x").digest("hex"),
      `sha256-${createHash("sha256").update("y").digest("base64")}`,
      "/nix/store/xz8sbxyhcnvr9q0v422xq1w5v8qxsd6c-home-manager-files",
      "ITHILDIN_INFRA_INVENTORY",
      "00000000-1111-2222-3333-444444444444",
    ].join("\n");
    expect(encodedBlocks(text)).toEqual([]);
  });

  it("decodes UTF-16LE base64, gzip+base64, base32 and contiguous percent-encoding", () => {
    setRuntimeInventory(collectRuntimeIdentity({ hostname: HOST }));
    const ps = Buffer.from(`echo ${HOST} && hostname`, "utf16le").toString("base64");
    expect(redactText(`powershell -EncodedCommand ${ps}`).text).toContain(
      "encoded data holding personal data",
    );
    const gz = gzipSync(file).toString("base64");
    expect(redactText(`payload=${gz}`).text).toContain("encoded data holding personal data");
    // Corrupt gzip magic is skipped cleanly without crashing.
    const badGz = Buffer.from([
      0x1f, 0x8b, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    ]).toString("base64");
    expect(redactText(`blob=${badGz}`).text).toBe(`blob=${badGz}`);
    // RFC 4648 base32 encoding of a string holding HOST.
    const b32Alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const toBase32 = (buf: Buffer) => {
      let bits = 0;
      let val = 0;
      let out = "";
      for (const byte of buf) {
        val = (val << 8) | byte;
        bits += 8;
        while (bits >= 5) {
          out += b32Alpha[(val >>> (bits - 5)) & 31];
          bits -= 5;
        }
      }
      if (bits > 0) out += b32Alpha[(val << (5 - bits)) & 31];
      return out.padEnd(Math.ceil(out.length / 8) * 8, "=");
    };
    const b32 = toBase32(Buffer.from(`connect to ${HOST} now`));
    expect(redactText(`token=${b32}`).text).toContain("encoded data holding personal data");
    const pct = [...Buffer.from(`host=${HOST}`)]
      .map((b) => `%${b.toString(16).padStart(2, "0")}`)
      .join("");
    expect(redactText(`https://example.com/?q=${pct}`).text).toContain(
      "encoded data holding personal data",
    );
    // Benign URL with isolated %20 stays untouched.
    const benign = "https://example.com/hello%20world";
    expect(encodedBlocks(benign)).toEqual([]);
  });

  it("is lifted by [allow-pii]", () => {
    setRuntimeInventory(collectRuntimeIdentity({ hostname: HOST }));
    const text = xxd(file);
    expect(redactText(text, new Set(["pii"])).text).toBe(text);
  });
});

describe("rot13 copies of a masked value", () => {
  it("withholds a rot13 copy of a value already masked", () => {
    setRuntimeInventory(collectRuntimeIdentity({ hostname: HOST }));
    expect(redactText(`ssh ${HOST}`).text).not.toContain(HOST);
    const result = redactText(`decoded: ${rot13(HOST)} done`);
    expect(result.text).not.toContain(rot13(HOST));
    expect(result.text).toContain("(rot13 of a masked value)");
    expect(result.text).toStartWith("decoded: ");
    expect(result.text).toEndWith(" done");
  });

  it("matches whole tokens only, and no short values", () => {
    expect(redactCopies("open the Notebook tab", ["rob"], () => {}).hits).toBe(0);
    const inside = `x${rot13("zqxlab")}y`;
    expect(redactCopies(inside, ["zqxlab"], () => {}).hits).toBe(0);
    expect(redactCopies(`see ${rot13("zqxlab")}.`, ["zqxlab"], () => {}).hits).toBe(1);
  });

  it("leaves rot13 of unmasked text alone", () => {
    const text = `notes ${rot13("ordinary words here")}`;
    expect(redactCopies(text, ["zqxlab"], () => {}).text).toBe(text);
  });

  it("skips values too short or without letters to rotate", () => {
    const text = `ab ${rot13("ab")} 10.0.0.1`;
    expect(redactCopies(text, ["ab", "10.0.0.1"], () => {}).hits).toBe(0);
  });

  it("is lifted by [allow-all]", () => {
    setRuntimeInventory(collectRuntimeIdentity({ hostname: HOST }));
    redactText(`ssh ${HOST}`);
    const text = `decoded: ${rot13(HOST)}`;
    expect(redactText(text, new Set(["all"])).text).toBe(text);
  });
});

describe("spelled copies of a masked value", () => {
  // "zqx": bytes 122 113 120, hex 7a 71 78, octal 172 161 170.
  const spelled = [
    String.raw`printf '\x7a\x71\x78'`,
    String.raw`printf '\x7A\x71\x78'`,
    String.raw`echo -e '\0172\0161\0170'`,
    String.raw`printf '\172\161\170'`,
    "curl https://example.com/%7a%71%78",
    "  122 113 120  10",
    "bytes: [122, 113, 120]",
    "0x7a, 0x71, 0x78",
    // A backslash, then u00 and the hex: built, so no layer decodes it early.
    ["7a", "71", "78"].map((h) => String.fromCharCode(92) + "u00" + h).join(""),
    // Inside a longer escaped string, the run still counts.
    String.raw`printf '\x0a\x7a\x71\x78\x0a'`,
  ];

  it("withholds each spelling of a value already masked", () => {
    for (const text of spelled) {
      const result = redactCopies(text, ["zqx"], () => {});
      expect(result.hits).toBe(1);
      expect(result.text).toContain("(an encoded copy of a masked value)");
      expect(spellsValue(text, ["zqx"])).toBe(true);
    }
  });

  it("leaves numbers that only contain the run, and short values", () => {
    for (const text of ["1122 113 120", "122 113 1200", "122 113 120.5", "7a 71 78"])
      expect(redactCopies(text, ["zqx"], () => {}).hits).toBe(0);
    expect(redactCopies(String.raw`\x7a\x71`, ["zq"], () => {}).hits).toBe(0);
    expect(spellsValue("plain text", ["zqx"])).toBe(false);
    expect(spellsValue(String.raw`\x7a\x71\x78`, [])).toBe(false);
  });

  it("keeps edits in the input's coordinates", () => {
    const edits: Array<[number, number]> = [];
    const text = "od: 122 113 120 end";
    redactCopies(text, ["zqx"], (start, end) => edits.push([start, end]));
    expect(edits).toEqual([[4, 15]]);
  });

  it("spells non-ASCII values as UTF-8 bytes, and skips \\u past the BMP", () => {
    expect(spellsValue(String.raw`\xc3\xa9t\xc3\xa9`.replace("t", String.raw`\x74`), ["été"])).toBe(
      true,
    );
    // As \u escapes: a value past the BMP has no four-digit spelling.
    const u = (units: number[]) =>
      units.map((n) => String.fromCharCode(92) + "u" + n.toString(16).padStart(4, "0")).join("");
    expect(spellsValue(u([0x61, 0x62, 0xd83d, 0xde00]), ["ab😀"])).toBe(false);
    expect(spellsValue(u([0x61, 0x62, 0x63]), ["abc"])).toBe(true);
  });

  it("withholds od's decimal bytes of a masked hostname", () => {
    setRuntimeInventory(collectRuntimeIdentity({ hostname: HOST }));
    expect(redactText(`ssh ${HOST}`).text).not.toContain(HOST);
    const decimal = [...Buffer.from(HOST)].join(" ");
    const result = redactText(`od -An -tu1:\n ${decimal}  10\n`);
    expect(result.text).not.toContain(decimal);
    expect(result.text).toContain("(an encoded copy of a masked value)");
  });
});
