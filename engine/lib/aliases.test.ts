import { expect, it, spyOn } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FIRST_NAMES } from "./first-names.ts";
import {
  AliasBook,
  aliasKind,
  aliasMatches,
  aliasSpans,
  expandIpv6,
  loadAliasKey,
  looksLikeAlias,
  registerAliasLabels,
  WordIndex,
} from "./aliases.ts";

const KEY = Buffer.alloc(32, 7);
const book = () => new AliasBook(KEY);

it("is stable for one key and different under another", () => {
  expect(book().host("zqx-api.zqxcorp.internal")).toBe(book().host("zqx-api.zqxcorp.internal"));
  expect(new AliasBook(Buffer.alloc(32, 8)).host("zqx-api.zqxcorp.internal")).not.toBe(
    book().host("zqx-api.zqxcorp.internal"),
  );
});

it("gives a cloud machine's name a stand-in address, the same way round each time", () => {
  for (const kind of ["ip", "ec2"]) {
    const real = `${kind}-10-32-7-61`;
    const host = book().host(`${real}.ec2.internal`);
    expect(host).toMatch(new RegExp(`^${kind}-\\d{1,3}(?:-\\d{1,3}){3}\\.\\w+\\.internal$`));
    expect(host).not.toContain("-32-7-61");
    expect(book().host(`${real}.ec2.internal`)).toBe(host);
  }
});

it("keeps role words and shared domains in hostnames", () => {
  const b = book();
  const db = b.host("prod-pg-use1.zqxcorp.internal");
  const web = b.host("web-01.zqxcorp.internal");
  expect(db).toMatch(/^prod-pg-use1\.[a-z]{7}\.internal$/);
  expect(web).toMatch(/^web-01\.[a-z]{7}\.internal$/);
  expect(db.split(".")[1]).toBe(web.split(".")[1]);
  expect(db).not.toContain("zqxcorp");
  // Nothing but role words: the first label is replaced anyway.
  expect(b.host("nas.lan").split(".")).toEqual([expect.not.stringMatching(/^nas$/), "lan"]);
});

it("maps identifying name parts consistently across hosts", () => {
  const b = book();
  const [a, c] = [b.host("zqxfalcon-web"), b.host("zqxfalcon-db")];
  expect(a).toMatch(/^[a-z]{9}-web$/);
  expect(a.split("-")[0]).toBe(c.split("-")[0]);
  expect(b.host("zqxfalcon")).toBe(a.split("-")[0]!);
});

it("mints stand-ins that look like the value: same shape, case and digits", () => {
  const b = book();
  const ticket = b.standIn("pii-custom-ticket", "ZQX-1234", "ticket");
  expect(ticket).toMatch(/^[A-Z]{3}-[1-9]\d{3}$/);
  expect(ticket).not.toBe("ZQX-1234");
  // One project key maps to one stand-in key.
  expect(b.standIn("pii-custom-ticket", "ZQX-77", "ticket").split("-")[0]).toBe(
    ticket.split("-")[0],
  );
  expect(b.standIn("pii-custom-handle", "zqk", "handle")).toMatch(/^[a-z]{3}$/);
  const person = b.standIn("pii-titled-name", "Zqxandra");
  expect(person).toMatch(/^[A-Z][a-z]+$/);
  expect(FIRST_NAMES.has(person.toLowerCase())).toBe(true);
  expect(aliasKind("pii-fleet-host-short")).toBe("host");
  expect(aliasKind("pii-inventory-runtime-home")).toBe("home");
  expect(aliasKind("pii-inventory-runtime-home-user")).toBe("user");
  expect(aliasKind("pii-tailscale-ip")).toBe("ipv4");
  expect(aliasKind("pii-customer-mac")).toBe("mac");
});

it("never mints a common word or a word already in the conversation", () => {
  const b = book();
  const first = b.standIn("pii-custom-handle", "zqk", "handle");
  const other = book();
  other.setCorpus(() => `const ${first} = 1`);
  const second = other.standIn("pii-custom-handle", "zqk", "handle");
  expect(second).not.toBe(first);
  expect(second).toMatch(/^[a-z]{3}$/);
});

it("keeps a stand-in where it was first minted across restarts", () => {
  const dir = mkdtempSync(join(tmpdir(), "alias-counters-"));
  try {
    const file = join(dir, "counters.json");
    const first = book();
    first.loadCounters(file);
    const standIn = first.standIn("pii-custom-handle", "zqk", "handle");
    first.saveCounters();
    expect(readFileSync(file, "utf8")).not.toContain("zqk");
    expect(statSync(file).mode & 0o777).toBe(0o600);
    const later = book();
    later.loadCounters(file);
    // Its first pick is in the conversation now, as the stand-in itself.
    later.setCorpus(() => standIn);
    expect(later.standIn("pii-custom-handle", "zqk", "handle")).toBe(standIn);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// After a restart only the saved counters knew the older values: a value new
// to the store took a pick one of them held, as the book had not seen it yet.
it("mints a new value after a restart as it would have without one", () => {
  const dir = mkdtempSync(join(tmpdir(), "alias-claims-"));
  try {
    const file = join(dir, "counters.json");
    const live = book();
    live.loadCounters(file);
    // A value whose first pick an earlier one holds: a fresh book gives it that pick.
    let bumped: { value: string; standIn: string } | undefined;
    for (let i = 0; !bumped && i < 5000; i++) {
      const value = `h${i.toString(36)}`;
      live.saveCounters();
      const standIn = live.standIn("pii-custom-handle", value, "handle");
      if (book().standIn("pii-custom-handle", value, "handle") !== standIn)
        bumped = { value, standIn };
    }
    expect(bumped).toBeDefined();
    const later = book();
    later.loadCounters(file);
    expect(later.standIn("pii-custom-handle", bumped!.value, "handle")).toBe(bumped!.standIn);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("finds stand-ins by what it minted, as whole words only", () => {
  const b = book();
  const host = b.host("zqxfalcon-web");
  const handle = b.standIn("pii-custom-handle", "zqk", "handle");
  const email = b.standIn("pii-email", "zqk@zqxcorp.io");
  const text = `ssh ${host} && echo ${handle} x${handle}y mail ${email}`;
  const found = b.matches(text);
  expect(found.map((match) => match.text)).toEqual(expect.arrayContaining([email, handle, host]));
  const glued = text.indexOf(`x${handle}y`);
  expect(
    found.some((match) => match.start > glued && match.start < glued + handle.length + 2),
  ).toBe(false);
  expect(b.resolve(email)?.value).toBe("zqk@zqxcorp.io");
  // A host composed from a known part.
  expect(b.resolve(`${host.split("-")[0]}-db`)?.value).toBe("zqxfalcon-db");
});

it("still recognizes the older hash-like stand-in shapes", () => {
  const hashed = ["host", "0a1b2c"].join("-");
  for (const ordinary of [
    ".env.example",
    "config.example",
    "www.example.com",
    "feature-123456",
    "build-abcdef",
    "10.0.0.1",
  ]) {
    expect(looksLikeAlias(ordinary)).toBe(false);
  }
  expect(looksLikeAlias(hashed)).toBe(true);
  expect(aliasSpans(`ssh ${hashed} && cat .env.example`)).toEqual([hashed]);
  registerAliasLabels(["employer", "Bad Label"]);
  expect(looksLikeAlias(["employer", "0a1b2c"].join("-"))).toBe(true);
});

it("links a user to their email and the email domain to its hosts", () => {
  const b = book();
  const email = b.email("zqxbob@zqxcorp.internal");
  expect(email.startsWith(`${b.user("zqxbob")}@`)).toBe(true);
  expect(email.endsWith(b.host("web.zqxcorp.internal").slice("web.".length))).toBe(true);
  expect(b.home("/home/zqxbob")).toBe(`/home/${b.user("zqxbob")}`);
});

it("keeps subnets together and the host octet in never-assigned space", () => {
  const b = book();
  const [x, y, z] = [b.ipv4("203.0.113.7")!, b.ipv4("203.0.113.9")!, b.ipv4("198.51.100.7")!];
  expect(x).toMatch(/^24[0-7]\.\d+\.\d+\.7$/);
  expect(x.split(".").slice(0, 3)).toEqual(y.split(".").slice(0, 3));
  expect(y.endsWith(".9")).toBe(true);
  expect(z.split(".").slice(0, 3)).not.toEqual(x.split(".").slice(0, 3));
  expect(b.ipv4("300.1.1.1")).toBeUndefined();
});

it("keeps /64s together in the IPv6 documentation prefix", () => {
  const b = book();
  const [x, y] = [b.ipv6("fd12:3456:789a:1::10")!, b.ipv6("fd12:3456:789a:1::20")!];
  expect(x.startsWith("2001:db8:")).toBe(true);
  expect(x.split(":").slice(0, 4)).toEqual(y.split(":").slice(0, 4));
  expect(x).not.toBe(y);
  expect(expandIpv6("::ffff:192.0.2.1")).toEqual(["0", "0", "0", "0", "0", "ffff", "c000", "201"]);
  expect(expandIpv6("1::2::3")).toBeUndefined();
});

it("mints by rule: network kinds, user@host, and a label when the value will not parse", () => {
  const b = book();
  expect(b.standIn("pii-ipv6", "fd12:3456:789a:1::10")).toBe(b.ipv6("fd12:3456:789a:1::10")!);
  expect(b.standIn("pii-mac", "a4:83:e7:12:34:56")).toBe(b.mac("a4:83:e7:12:34:56")!);
  // Unparseable: a labelled stand-in, never the value itself.
  for (const [rule, value] of [
    ["pii-ipv4", "300.1.1.1"],
    ["pii-ipv6", "1::2::3"],
    ["pii-mac", "zqxcorp"],
  ] as const) {
    const standIn = b.standIn(rule, value);
    expect(standIn).not.toBe(value);
    expect(b.valueOf(standIn)).toBe(value);
  }
  const pair = b.standIn("pii-user-at-host", "deploy@FatMan");
  expect(pair).toBe(`${b.user("deploy")}@${b.host("FatMan")}`);
  expect(b.resolve(pair)?.value).toBe("deploy@FatMan");
  expect(b.standIn("pii-user-at-host", "deploy")).toBe(b.user("deploy"));
});

it("resolves composites by their parts, and says when a part is unknown", () => {
  const b = book();
  const email = b.standIn("pii-email", "zqk@zqxcorp.io");
  // Mail ignores case: the upper-cased stand-in resolves, upper-cased.
  expect(b.resolve(email.toUpperCase())?.value).toBe("ZQK@ZQXCORP.IO");
  // A known user at an unknown domain keeps the domain as written.
  const user = email.slice(0, email.indexOf("@"));
  expect(b.resolve(`${user}@example.test`)?.value).toBe("zqk@example.test");
  // An unknown user: nothing to resolve, in either case.
  expect(b.resolve("nobody@example.test")).toBeUndefined();
  expect(b.resolve("NOBODY@EXAMPLE.TEST")).toBeUndefined();
  // The host octet moves with the /24; a /24 no one minted resolves to nothing.
  const ip = b.ipv4("203.0.113.7")!;
  expect(b.resolve(ip.replace(/\.7$/, ".9"))?.value).toBe("203.0.113.9");
  const other = ip.split(".");
  other[2] = String((Number(other[2]) + 1) % 256);
  expect(b.resolve(other.join("."))).toBeUndefined();
});

it("marks a stand-in two values claim as ambiguous, and composites built on it", () => {
  const b = book();
  const standIn = b.standIn("pii-custom-handle", "zqk", "handle");
  // Recorded again for another value: neither can be trusted.
  (b as unknown as { record(s: string, v: string, r: string): void }).record(
    standIn,
    "zqxother",
    "pii-custom-handle",
  );
  expect(b.resolve(standIn)).toBeNull();
  expect(b.resolve(`${standIn}@example.test`)).toBeNull();
  expect(b.resolve(`${standIn}@example.test`.toUpperCase())).toBeNull();
});

it("falls back to an in-process key when the key file cannot be read or created", () => {
  const dir = mkdtempSync(join(tmpdir(), "alias-key-"));
  const warn = spyOn(process.stderr, "write").mockImplementation(() => true);
  try {
    // A directory where the file should be: unreadable, not missing.
    const asDir = join(dir, "is-a-dir");
    mkdirSync(asDir);
    expect(loadAliasKey(asDir)).toHaveLength(32);
    expect(String(warn.mock.calls.at(-1)?.[0])).toContain("alias key file is unreadable");
    // Missing, in a directory nothing can be created in.
    const locked = join(dir, "locked");
    mkdirSync(locked, { mode: 0o500 });
    expect(loadAliasKey(join(locked, "alias-key"))).toHaveLength(32);
    expect(String(warn.mock.calls.at(-1)?.[0])).toContain("cannot create alias key file");
    chmodSync(locked, 0o700);
  } finally {
    warn.mockRestore();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("loses a counters save it cannot write, without throwing", () => {
  const dir = mkdtempSync(join(tmpdir(), "alias-save-"));
  try {
    const b = book();
    b.loadCounters(join(dir, "missing", "counters.json"));
    b.standIn("pii-custom-handle", "zqk", "handle");
    expect(() => b.saveCounters()).not.toThrow();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("makes MACs locally administered and keeps their format", () => {
  const b = book();
  expect(b.mac("a4:83:e7:12:34:56")).toMatch(/^02(?::[0-9a-f]{2}){5}$/);
  expect(b.mac("A4-83-E7-12-34-56")).toMatch(/^02(?:-[0-9A-F]{2}){5}$/);
});

it("remembers the value behind each stand-in and flags collisions", () => {
  const b = book();
  const alias = b.standIn("pii-fleet-host", "zqxhost");
  expect(b.valueOf(alias)).toBe("zqxhost");
  expect(b.isStandIn(alias)).toBe(true);
  b.clear();
  expect(b.valueOf(alias)).toBeUndefined();
});

it("creates a private key file once and reuses it", () => {
  const dir = mkdtempSync(join(tmpdir(), "alias-key-"));
  try {
    const file = join(dir, "state", "alias-key");
    const first = loadAliasKey(file);
    expect(statSync(file).mode & 0o777).toBe(0o600);
    expect(loadAliasKey(file).equals(first)).toBe(true);
    expect(readFileSync(file, "utf8").trim()).toMatch(/^[0-9a-f]{64}$/);
    writeFileSync(file, "not a key\n");
    const warn = spyOn(process.stderr, "write").mockImplementation(() => true);
    try {
      expect(loadAliasKey(file).equals(first)).toBe(false);
      expect(String(warn.mock.calls[0]?.[0])).toContain("alias key file is malformed");
    } finally {
      warn.mockRestore();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("takes a .example stand-in whole before punctuation, not inside a longer name", () => {
  const standIn = ["n3c9d0e", "corp", "example"].join(".");
  for (const text of [
    `mail ${standIn}.`,
    `mail ${standIn}. Next`,
    `(${standIn}).`,
    `${standIn},`,
  ]) {
    expect(aliasMatches(text).map((match) => match.text)).toContain(standIn);
  }
  expect(aliasMatches(`${standIn}.com`).map((match) => match.text)).not.toContain(standIn);
});

it("knows its longest stand-in, for a stream's hold", () => {
  const b = book();
  expect(b.longestStandIn()).toBe(0);
  const short = b.standIn("pii-swapback-user", "zqx");
  const long = b.standIn("pii-swapback-host", "a.very.long.host.name.zqxcorp.internal");
  expect(b.longestStandIn()).toBe(Math.max(short.length, long.length));
});

it("lists minted stand-ins, values and resolved entries", () => {
  const b = book();
  expect(b.standIns()).toEqual([]);
  const ticket = b.standIn("pii-custom-ticket", "ZQX-1234", "ticket");
  expect(b.standIns()).toContain(ticket);
  expect(b.values()).toContain("ZQX-1234");
  expect(b.known().map((entry) => entry.value)).toContain("ZQX-1234");
});

it("keeps a 16-digit value under 2^53 under it, so it stays a JSON number", () => {
  const aliases = book();
  const max = BigInt(Number.MAX_SAFE_INTEGER);
  for (let i = 0n; i < 3000n; i++) {
    const value = String(
      1_000_000_000_000_000n + ((i * 2_999_999_999_999n) % (max - 999_999_999_999_999n)),
    );
    const standIn = aliases.label("credit-card", value);
    expect(standIn).toHaveLength(16);
    expect(BigInt(standIn) <= max).toBe(true);
  }
});

it("pulls stream hold cut back when buffered text ends with a multi-word stand-in prefix", () => {
  const b = book();
  const standIn = b.standIn("pii-gazetteer-name", "Zqxina Velmarr");
  const first = standIn.split(" ")[0]!;
  const held = `Hello ${first} `;
  expect(b.holdPrefixStart(held, held.length)).toBe("Hello ".length);
  expect(b.holdPrefixStart("Hello world ", 12)).toBe(12);
  b.clear();
  expect(b.holdPrefixStart(held, held.length)).toBe(held.length);
  expect(aliasKind("pii-po-box")).toBe("label");
  expect(b.standIn("pii-po-box", "P.O. Box 4812")).not.toContain("4812");
  expect(b.standIn("pii-uk-postcode", "SW1A 1AA")).not.toBe("SW1A 1AA");
  expect(b.standIn("pii-us-aba-routing", "021000021")).not.toBe("021000021");
  expect(b.standIn("pii-uk-nhs", "9434765919")).not.toBe("9434765919");
});

// One stand-in for both spellings gave the second back as the first.
it("gives each spelling of a value its own stand-in, and each comes back exactly", () => {
  for (const [rule, ...spellings] of [
    ["pii-home-user", "Zqxandra", "zqxandra", "ZQXANDRA"],
    ["pii-inventory-runtime-host", "ZQXLAB-KWVRT7", "zqxlab-kwvrt7"],
    ["pii-email", "Zqx.Vey@Zqxcorp.com", "zqx.vey@zqxcorp.com"],
    ["pii-ipv6-private", "fd12:3456:789a:1::42", "FD12:3456:789A:1::42"],
    ["pii-ipv6-private", "fd12:3456:789a:1::42", "fd12:3456:789a:1:0:0:0:42"],
  ] as const) {
    const b = book();
    const standIns = spellings.map((value) => b.standIn(rule, value));
    expect(new Set(standIns).size).toBe(spellings.length);
    expect(standIns.map((standIn) => b.resolve(standIn)?.value)).toEqual([...spellings]);
  }
});

it("never cuts a streamed reply inside a stand-in whose last word starts another", () => {
  const b = book();
  const names = ["Zqa", "Zqe", "Zqi", "Zqo", "Zqu", "Vey", "Wox", "Kij"].flatMap((first) =>
    ["Okaz", "Lindz", "Mbez", "Ferrz", "Halvz", "Tregz"].map((last) => `${first} ${last}`),
  );
  const standIns = names.map((name) => b.standIn("pii-gazetteer-name", name));
  // The shape that broke: a stand-in starting with another's last word.
  const last = standIns[0]!.split(" ")[1]!;
  (b as unknown as { record(s: string, v: string, r: string): void }).record(
    `${last} Zqxend`,
    "Zqxother Name",
    "pii-gazetteer-name",
  );
  for (const standIn of standIns) {
    const held = `Dear ${standIn} `;
    expect([5, held.length]).toContain(b.holdPrefixStart(held, held.length));
  }
  expect(b.holdPrefixStart(`Dear ${standIns[0]} `, `Dear ${standIns[0]} `.length)).toBe(5);
});

it("finds known words the way a search for each of them does", () => {
  // Small alphabets, so words start, overlap and end inside one another. The
  // last two share the head number of an ASCII pair.
  let seed = 1;
  const pick = (from: string) => {
    seed = (seed * 48271) % 2147483647;
    return from[seed % from.length]!;
  };
  const make = (size: number, from: string) =>
    Array.from({ length: size }, () => pick(from)).join("");
  const ends = (char: string | undefined) => !/[A-Za-z0-9]/.test(char ?? "");
  for (let round = 0; round < 300; round++) {
    const from = round % 2 ? "ab-" : "abnA.\\ éšŁ";
    const least = round % 3 ? 2 : 1;
    const words = Array.from({ length: 6 }, (_, i) => make(least + (i % 4), from));
    const index = new WordIndex();
    for (const word of words) index.add(word);
    const text = make(80, from);
    for (const whole of [true, false]) {
      const expected: Array<{ start: number; end: number }> = [];
      for (let at = 0; at < text.length; at++) {
        const escaped = text[at - 2] === "\\" && /[ntr]/.test(text[at - 1]!);
        if (whole && !ends(text[at - 1]) && !escaped) continue;
        const sizes = words
          .filter((word) => text.startsWith(word, at))
          .map((word) => word.length)
          .filter((size) => !whole || ends(text[at + size]));
        if (!sizes.length) continue;
        expected.push({ start: at, end: at + Math.max(...sizes) });
        at += Math.max(...sizes) - 1;
      }
      expect([...index.find(text, whole)]).toEqual(expected);
    }
  }
  const index = new WordIndex();
  index.add("ab");
  index.clear();
  expect([...index.find("ab", true)]).toEqual([]);
});
