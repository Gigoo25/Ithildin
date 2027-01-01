import { describe, expect, it } from "bun:test";
import { redactText } from "../core.ts";
import { isCodeAnnotation, isCodeReference, isUnitName } from "./misreads.ts";
import { scan } from "./rules.ts";

const hit = (text: string, id: string) => scan(text).some((f) => f.ruleId === id);
// Joined here, so no literal in this file has the shape under test.
const join = (...parts: string[]) => parts.join("");

describe("matches that are something else", () => {
  it("reads a type or an expression after a credential label as code", () => {
    for (const text of [
      "  password: string;",
      "  apiKey?: string | undefined;",
      "  privateKey: CryptoKey;",
      "def login(user: str, password: Optional[str]):",
      "password = forms.CharField(max_length=32)",
      "password = form.password",
      "  password VARCHAR(255) NOT NULL,",
      "  token: AccessToken,",
    ])
      expect(redactText(text).text).toBe(text);
  });

  it("still takes a value that only looks a little like code", () => {
    for (const [value, following] of [
      ["Str1ngToken", ";"],
      ["hunterzwei99", ";"],
      ["Token", ""],
      ["set", ""],
      ["connect('hunterzwei99')", ";"],
      ["form.hunterzwei99", ""],
      [`string${"a|".repeat(200)}`, ";"],
    ] as const)
      expect({ value, code: isCodeAnnotation(value, following) }).toEqual({ value, code: false });
  });

  it("reads go test's report as test names, and PASS: as a password elsewhere", () => {
    expect(hit("--- PASS: TestParseThing (0.00s)", "env-assignment")).toBe(false);
    expect(hit("    --- PASS: TestParse/empty_input (0.01s)", "env-assignment")).toBe(false);
    expect(hit(join("PASS: ", "TestParse", "Thing9"), "env-assignment")).toBe(true);
    expect(hit(join("PASS: ", "hunterzwei99", " (0.01s)"), "env-assignment")).toBe(true);
  });

  it("reads a systemd unit as a unit, and an address as an address", () => {
    for (const text of ["systemctl status foo@bar.service", "getty@tty1.service", "zqx@a.timer."])
      for (const id of ["pii-email", "pii-user-at-host"]) expect(hit(text, id)).toBe(false);
    for (const host of ["zqxmail.services", "zqx.service.io"])
      expect(hit(join("mail wvutq", "@", host), "pii-email")).toBe(true);
    expect(isUnitName("foo@bar.service")).toBe(true);
    expect(isUnitName("bar.service")).toBe(false);
  });

  it("does not read decimals and number columns as identity numbers", () => {
    const resident = join("11010119900307", "8515");
    expect(hit(`score 0.${resident}`, "pii-resident-id-cn")).toBe(false);
    expect(hit(`id ${resident}`, "pii-resident-id-cn")).toBe(true);
    expect(hit(`1.${resident}`, "pii-resident-id-cn")).toBe(true);
    const spaced = ["123", "45", "6789"].join(" ");
    expect(hit(`10:22.${spaced}`, "pii-ssn")).toBe(false);
    expect(hit(`ssn ${spaced}`, "pii-ssn")).toBe(true);
    expect(hit(`1.${spaced.replaceAll(" ", "-")}`, "pii-ssn")).toBe(true);
  });

  it("does not read a token count as a bank account", () => {
    const number = join("1185", "1582");
    for (const text of [`read savings ${number} tokens`, `account usage ${number} bytes`])
      expect(hit(text, "pii-us-bank-account")).toBe(false);
    for (const text of [`savings account ${number}`, `routing ${number}`, `checking ${number}`])
      expect(hit(text, "pii-us-bank-account")).toBe(true);
  });

  it("does not read a code reference as a username or a host", () => {
    expect(hit("f(user=self.user)", "pii-labeled-user")).toBe(false);
    expect(hit("user = cfg.name;", "pii-labeled-user")).toBe(false);
    expect(hit(join("user = wvutq", ".zqx"), "pii-labeled-user")).toBe(true);
    expect(hit(join('user = "cfg', '.name"'), "pii-labeled-user")).toBe(true);
    expect(isCodeReference("cfg.name")).toBe(true);
    for (const text of ["settings.server.local", "opts.home.enable", "xdg.home", "window.a.local"])
      expect(hit(text, "pii-internal-host")).toBe(false);
    for (const host of ["router.home", "node.internal", "settings.lan"])
      expect(hit(`ping ${host}`, "pii-internal-host")).toBe(true);
  });
});
