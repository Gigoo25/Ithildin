import { createHash } from "node:crypto";
import {
  isAwsSecret,
  isCommandPassword,
  isCustomerNumber,
  isInternationalPhone,
  isLiteralCredential,
  isLiteralPassword,
  isNationalInsurance,
  isProsePassword,
  isRandomCredential,
} from "./context-validators.ts";

// The checksum algorithms and range checks a rule may name in its `validate`
// field.
//
// These are code where the rules are data: a rule says `"validate": "luhn"` and
// the registry at the foot of this file resolves the name. Each answers one
// question about one value — does this pass the checksum, is this address
// reserved — and none of them knows what a rule is.

// Luhn algorithm checksum validation. Returns true if the number (digits only) passes.
// Card numbers every payment gateway publishes as test data. They pass Luhn by
// design, and a developer pasting one into a prompt or a fixture is not leaking
// anything — but the block reads the same as a real one, and that is the kind of
// block that gets the tool turned off.
const TEST_CARD_NUMBERS = new Set([
  "4242424242424242",
  "4111111111111111",
  "4012888888881881",
  "4000056655665556",
  "5555555555554444",
  "5105105105105100",
  "5200828282828210",
  "378282246310005",
  "371449635398431",
  "6011111111111117",
  "6011000990139424",
  "3056930009020004",
  "3566002020360505",
]);

// A card number that is not published test data and passes the checksum. This
// is what the `luhn` validator resolves to: `luhn` alone answers a narrower
// question, and having one function answer both meant it returned false for
// numbers that do pass the checksum.
export function isRealCardNumber(str: string): boolean {
  if (TEST_CARD_NUMBERS.has(str.replace(/\D/g, ""))) return false;
  return luhn(str);
}

// AWS writes every key in its documentation with `EXAMPLE` where the random
// part would end — `AKIAIOSFODNN7EXAMPLE`, `ASIAIOSFODNN7EXAMPLE`,
// `AKIAI44QH8DHBEXAMPLE`. Those appear in setup guides, in READMEs that copy
// them, and in this project's own documentation, and a block on one reads
// exactly like a block on a live key.
//
// The suffix is the test rather than a list of bodies. The bodies differ
// between guides, so a list would exempt the three anyone thought to write down
// and block the fourth. The convention is what AWS keeps to. What it costs is a
// real key whose last seven characters spell the word, one in thirty-six to the
// seventh, and the rule's own character class keeps that to uppercase keys.
export function isRealAwsKey(str: string): boolean {
  return !/EXAMPLE$/.test(str);
}

export function luhn(str: string): boolean {
  const digits = str.replace(/\D/g, "");
  if (digits.length === 0) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = parseInt(digits[i] ?? "", 10);
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

// ── National ID checksum validators ──────────────────────────────────────────

// Japanese Individual Number (My Number): 12 digits, weighted checksum over the
// first 11 digits with weights 6,5,4,3,2,7,6,5,4,3,2. The 12th digit is
// 11 - (sum mod 11). When the remainder is 0 or 1, the check digit is 0.
// Spec: 地方公共団体情報システム機構 (J-LIS).
export function validateMyNumber(input: string): boolean {
  // Twelve of the same digit satisfies the weighted sum by arithmetic, not by
  // being anyone's number. Padding, zeroed records and hex dumps are full of
  // them.
  if (/^(\d)\1*$/.test(input.replace(/[-\s]/g, ""))) return false;
  const digits = input.replace(/\D/g, "");
  if (digits.length !== 12) return false;
  const weights = [6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2];
  let sum = 0;
  for (let i = 0; i < 11; i++) {
    sum += parseInt(digits[i] ?? "", 10) * (weights[i] ?? 0);
  }
  const remainder = sum % 11;
  const checkDigit = remainder <= 1 ? 0 : 11 - remainder;
  return checkDigit === parseInt(digits[11] ?? "", 10);
}

// French NIR (Numéro de sécurité sociale / INSEE): 15 digits, 2-digit check key
// computed as 97 - (N mod 97) over the leading 13 digits. Corsica departements
// use 2A/2B, substituted to 19/18 before the mod. The 13-digit value can exceed
// Number.MAX_SAFE_INTEGER, so BigInt is used. Spec: INSEE / décret n°82-103.
export function validateFrenchNIR(input: string): boolean {
  const cleaned = input.replace(/\s/g, "");
  let nir13: string;
  let keyStr: string;

  const standard = cleaned.match(/^([12]\d{12})(\d{2})$/);
  const corseA = cleaned.match(/^([12]\d{4}2A\d{6})(\d{2})$/i);
  const corseB = cleaned.match(/^([12]\d{4}2B\d{6})(\d{2})$/i);

  if (standard) {
    nir13 = standard[1] ?? "";
    keyStr = standard[2] ?? "";
  } else if (corseA) {
    nir13 = (corseA[1] ?? "").replace(/2A/i, "19");
    keyStr = corseA[2] ?? "";
  } else if (corseB) {
    nir13 = (corseB[1] ?? "").replace(/2B/i, "18");
    keyStr = corseB[2] ?? "";
  } else {
    return false;
  }

  const num = BigInt(nir13);
  const computedKey = 97 - Number(num % 97n);
  return computedKey === parseInt(keyStr, 10);
}

// Italian Codice Fiscale: 16 alphanumeric chars. The last char is a control
// character computed by summing odd/even position values (different maps) mod 26.
// Spec: Agenzia delle Entrate, DM 12 giugno 2007.
const CF_ODD_VALUES: Record<string, number> = {
  "0": 1,
  "1": 0,
  "2": 5,
  "3": 7,
  "4": 9,
  "5": 13,
  "6": 15,
  "7": 17,
  "8": 19,
  "9": 21,
  A: 1,
  B: 0,
  C: 5,
  D: 7,
  E: 9,
  F: 13,
  G: 15,
  H: 17,
  I: 19,
  J: 21,
  K: 2,
  L: 4,
  M: 18,
  N: 20,
  O: 11,
  P: 3,
  Q: 6,
  R: 8,
  S: 12,
  T: 14,
  U: 16,
  V: 10,
  W: 22,
  X: 25,
  Y: 24,
  Z: 23,
};

export function validateCodiceFiscale(input: string): boolean {
  const cf = input.toUpperCase().replace(/\s/g, "");
  // Omocodia: when two people would share the first fifteen characters, the
  // Agenzia delle Entrate substitutes letters for digits from the right,
  // 0=L 1=M 2=N 3=P 4=Q 5=R 6=S 7=T 8=U 9=V, over the seven numeric
  // positions. Requiring digits there rejected every substituted code — all
  // of them issued to real people. The check character below needs no change:
  // it is defined over the substituted fifteen, and the odd/even tables
  // already carry letters.
  if (!/^[A-Z]{6}[0-9LMNPQRSTUV]{2}[A-Z][0-9LMNPQRSTUV]{2}[A-Z][0-9LMNPQRSTUV]{3}[A-Z]$/.test(cf))
    return false;

  let sum = 0;
  for (let i = 0; i < 15; i++) {
    const ch = cf[i] ?? "";
    if (i % 2 === 0) {
      sum += CF_ODD_VALUES[ch] ?? -1;
    } else if (/[0-9]/.test(ch)) {
      sum += parseInt(ch, 10);
    } else {
      sum += ch.charCodeAt(0) - 65;
    }
  }
  const expected = String.fromCharCode(65 + (sum % 26));
  return expected === cf[15];
}

// German Steuer-Identifikationsnummer (IdNr.): 11 digits, first digit non-zero.
// The procedure is ISO/IEC 7064 MOD 11,10, though the tax administration's own
// specification states it as code rather than by that name.
//
// Deliberately not enforced: the digit-composition rule. Since 2016 it reads
// "exactly one digit occurs twice or three times in positions 1-10", replacing
// an older "exactly twice". Adding the older form as a tightening would reject
// valid current numbers.
// Spec: ELSTER, Prüfung der Steuer- und Steueridentifikationsnummer, §2.2.
export function validateGermanIdNr(input: string): boolean {
  const cleaned = input.replace(/\s/g, "");
  if (!/^[1-9]\d{10}$/.test(cleaned)) return false;

  let produkt = 10;
  for (let i = 0; i < 10; i++) {
    let summe = (parseInt(cleaned[i] ?? "", 10) + produkt) % 10;
    if (summe === 0) summe = 10;
    produkt = (summe * 2) % 11;
  }
  let check = 11 - produkt;
  if (check === 10) check = 0;
  return check === parseInt(cleaned[10] ?? "", 10);
}

// Spanish DNI (8 digits + letter) and NIE (X/Y/Z + 7 digits + letter). The
// control letter is selected from TRWAGMYFPDXBNJZSQVHLCKE by the number mod 23.
// NIE leading letters map X→0, Y→1, Z→2 before the mod.
// The X/Y/Z mapping and the mod-23 alphabet are what every implementation uses,
// but they were not confirmed against a Spanish government source here — the
// Interior page that documents them was unreachable. The governing decree is
// Real Decreto 255/2025, which repealed RD 1553/2005 on 2025-04-02, and it
// specifies neither digit count nor separator. The Agencia Tributaria describes
// the number as "ocho dígitos ... más una letra de control", with no separator.
// Hyphens are stripped above so both the official and the common form are read.
const NIF_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE";

export function validateSpanishNIF(input: string): boolean {
  const cleaned = input.toUpperCase().replace(/[\s-]/g, "");

  const dni = cleaned.match(/^(\d{8})([A-Z])$/);
  if (dni) {
    return NIF_LETTERS[parseInt(dni[1] ?? "", 10) % 23] === dni[2];
  }

  const nie = cleaned.match(/^([XYZ])(\d{7})([A-Z])$/);
  if (nie) {
    const prefix = nie[1] === "X" ? "0" : nie[1] === "Y" ? "1" : "2";
    const num = parseInt(prefix + (nie[2] ?? ""), 10);
    return NIF_LETTERS[num % 23] === nie[3];
  }

  return false;
}

// Korean Resident Registration Number (RRN, 주민등록번호): 13 digits.
// Checksum is (11 - (weighted sum mod 11)) mod 10 with weights
// 2,3,4,5,6,7,8,9,2,3,4,5 over the first 12 digits.
// Numbers newly issued or changed on or after 2020-10-05 randomize digits 8-13,
// and the check digit is the 13th — so it is inside the randomized block and the
// weighted sum above holds only by chance, roughly one time in ten. Treat a pass
// as evidence, never as a requirement. 주민등록법 시행규칙 제2조 (행정안전부령
// 제204호) now reads "생년월일ㆍ성별 등을 표시할 수 있는 13자리의 숫자", with the
// 지역 (region) term of the older text removed. No rule ever specified the check
// digit, so no rule announces its end either.
// Spec: 주민등록법 시행규칙 제2조. 주민등록 사무편람 (Ministry of the Interior and Safety).
export function validateKoreanRRN(input: string): boolean {
  const s = input.replace(/[-\s]/g, "");
  if (!/^\d{13}$/.test(s)) return false;
  const weights = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5];
  let sum = 0;
  for (let i = 0; i < 12; i++) {
    sum += parseInt(s[i] ?? "", 10) * (weights[i] ?? 0);
  }
  const check = (11 - (sum % 11)) % 10;
  return check === parseInt(s[12] ?? "", 10);
}

// Korean Business Registration Number (사업자등록번호): 10 digits. Uses the
// NTS (Hometax) standard algorithm: weights 1,3,7,1,3,7,1,3,5 over digits 1-9,
// plus floor(digit9 × 5 / 10), and the check digit is (10 - (sum mod 10)) mod 10.
export function validateKoreanBRN(input: string): boolean {
  const s = input.replace(/[-\s]/g, "");
  if (!/^\d{10}$/.test(s)) return false;
  const weights = [1, 3, 7, 1, 3, 7, 1, 3, 5];
  let sum = 0;
  for (let i = 0; i < 9; i++) {
    sum += parseInt(s[i] ?? "", 10) * (weights[i] ?? 0);
  }
  sum += Math.floor((parseInt(s[8] ?? "", 10) * 5) / 10);
  return (10 - (sum % 10)) % 10 === parseInt(s[9] ?? "", 10);
}

// Chinese Resident Identity Card (居民身份证): 18 chars (17 digits + check).
// ISO 7064 MOD 11-2 per GB 11643-1999. Weights
// 7,9,10,5,8,4,2,1,6,3,7,9,10,5,8,4,2. Remainder maps to "10X98765432".
export function validateChineseID(input: string): boolean {
  const s = input.toUpperCase().replace(/[-\s]/g, "");
  if (!/^\d{17}[\dX]$/.test(s)) return false;
  const weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
  const code = "10X98765432";
  let sum = 0;
  for (let i = 0; i < 17; i++) {
    sum += parseInt(s[i] ?? "", 10) * (weights[i] ?? 0);
  }
  return code[sum % 11] === s[17];
}

// IPv4 reserved / non-public ranges. Returns true for addresses that should
// NOT be flagged as PII (loopback, private, link-local, TEST-NET, multicast,
// reserved, CGN, benchmarking). Used by pii-ipv4-public to keep only public IPs.
export function isReservedIpv4(ip: string): boolean {
  const octets = ip.split(".");
  // Require exactly 4 octets of 1–3 digits each, so partial parses
  // (e.g. "1a" → 1 via parseInt) are treated as malformed, not public.
  if (octets.length !== 4 || octets.some((o) => !/^\d{1,3}$/.test(o))) {
    return true;
  }
  const parts = octets.map((o) => parseInt(o, 10));
  if (parts.some((p) => p > 255)) {
    return true;
  }
  const a = parts[0] ?? 0;
  const b = parts[1] ?? 0;
  const c = parts[2] ?? 0;
  if (a === 0 || a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGN 100.64.0.0/10
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // private
  if (a === 192 && b === 0 && c === 0) return true; // IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 6to4 relay anycast (deprecated)
  if (a === 192 && b === 168) return true; // private
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmark
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast + reserved
  return false;
}

// Each group must be 1–4 hex digits. Anything else is malformed.
const isHexGroup = (g: string): boolean => /^[0-9a-f]{1,4}$/.test(g);
// The eight 16-bit groups of an address, or null when it is malformed.
// Handles both compressed (::) and fully-expanded (0:0:0:0:0:0:0:1) forms.
function ipv6Groups(ip: string): number[] | null {
  const lower = ip.toLowerCase();

  // Multiple :: is invalid.
  const halves = lower.split("::");
  if (halves.length > 2) return null;

  // Split and expand :: notation into zero groups.
  let groups: number[];
  if (halves.length === 1) {
    const raw = lower.split(":");
    if (raw.some((g) => !isHexGroup(g))) return null;
    groups = raw.map((g) => Number.parseInt(g, 16));
  } else {
    const leftRaw = halves[0] ? halves[0].split(":") : [];
    const rightRaw = halves[1] ? halves[1].split(":") : [];
    if (leftRaw.some((g) => !isHexGroup(g)) || rightRaw.some((g) => !isHexGroup(g))) {
      return null;
    }
    // Too many groups to fit in 128 bits — malformed. A "::" that compresses
    // zero groups (left + right === 8) is also invalid per RFC 4291 §2.2.
    if (leftRaw.length + rightRaw.length >= 8) return null;
    const left = leftRaw.map((g) => Number.parseInt(g, 16));
    const right = rightRaw.map((g) => Number.parseInt(g, 16));
    const zeros = Array(8 - left.length - right.length).fill(0);
    groups = [...left, ...zeros, ...right];
  }

  return groups.length === 8 ? groups : null;
}

// IPv6 reserved / non-public ranges. Returns true for addresses that should
// NOT be flagged as PII (loopback, unspecified, link-local, unique-local,
// multicast, documentation). Used by pii-ipv6.
export function isReservedIpv6(ip: string): boolean {
  const groups = ipv6Groups(ip);
  if (groups === null) return true; // malformed — treat as reserved

  // Unspecified (::)
  if (groups.every((g) => g === 0)) return true;
  // Loopback (::1)
  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return true;
  // Link-local fe80::/10
  if ((groups[0] ?? 0) >= 0xfe80 && (groups[0] ?? 0) <= 0xfebf) return true;
  // Unique-local fc00::/7
  if (((groups[0] ?? 0) & 0xfe00) === 0xfc00) return true;
  // Multicast ff00::/8
  if (((groups[0] ?? 0) & 0xff00) === 0xff00) return true;
  // Documentation 2001:db8::/32
  if ((groups[0] ?? 0) === 0x2001 && (groups[1] ?? 0) === 0x0db8) return true;

  return false;
}

// Link-local fe80::/10 and unique-local fc00::/7: what a LAN or a tailnet
// (fd7a:115c:a1e0::/48) hands out, so the IPv6 side of the private IPv4
// ranges pii-ipv4 masks. A bare prefix (fe80::, fd00::) names a range in
// prose, not a machine, and is left alone.
export function isPrivateIpv6(ip: string): boolean {
  const groups = ipv6Groups(ip);
  if (groups === null) return false;
  const [first = 0, ...rest] = groups;
  if (rest.every((g) => g === 0)) return false;
  return (first & 0xffc0) === 0xfe80 || (first & 0xfe00) === 0xfc00;
}

// ── Validator registry ───────────────────────────────────────────────────────
// Validators are code (checksum algorithms), not data. They live here and are
// referenced by name from the JSON config. User-defined rules can use any of
// these validators or omit `validate` entirely.

// A Japanese telephone number: ten digits, or eleven for a mobile. The pattern
// alone also matched `01-02-2024`, which is a date, and `0000 0000 0000`, which
// is an identifier. Freephone prefixes are excluded — 0120 and 0800 belong to a
// business and are printed to be dialled.
export function validateJapanesePhone(input: string): boolean {
  const digits = input.replace(/\D/g, "");
  if (!/^0\d{8,10}$/.test(digits)) return false;
  if (digits.length !== 10 && digits.length !== 11) return false;
  if (/^0(?:120|800)/.test(digits)) return false;
  return true;
}

// ── Crypto, token, financial and additional national ID checksums ────────────

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function decodeBase58Check(input: string): Buffer | null {
  let value = 0n;
  for (const ch of input) {
    const idx = BASE58.indexOf(ch);
    if (idx < 0) return null;
    value = value * 58n + BigInt(idx);
  }
  const bytes: number[] = [];
  while (value > 0n) {
    bytes.push(Number(value & 0xffn));
    value >>= 8n;
  }
  for (const ch of input) {
    if (ch !== "1") break;
    bytes.push(0);
  }
  bytes.reverse();
  if (bytes.length < 5) return null;
  const payload = Buffer.from(bytes.slice(0, -4));
  const sum = createHash("sha256").update(createHash("sha256").update(payload).digest()).digest();
  for (let i = 0; i < 4; i++) if (bytes[bytes.length - 4 + i] !== sum[i]) return null;
  return payload;
}

function bech32Polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((b >>> i) & 1) chk ^= BECH32_GEN[i]!;
  }
  return chk;
}

function decodeBech32(
  input: string,
): { hrp: string; data: number[]; spec: "bech32" | "bech32m" } | null {
  if (input.length > 90 || (input !== input.toLowerCase() && input !== input.toUpperCase()))
    return null;
  const lower = input.toLowerCase();
  const sep = lower.lastIndexOf("1");
  if (sep < 1 || lower.length - sep - 1 < 6) return null;
  const hrp = lower.slice(0, sep);
  const values: number[] = [];
  for (let i = sep + 1; i < lower.length; i++) {
    const idx = BECH32.indexOf(lower[i]!);
    if (idx < 0) return null;
    values.push(idx);
  }
  const expanded: number[] = [];
  for (let i = 0; i < hrp.length; i++) expanded.push(hrp.charCodeAt(i) >>> 5);
  expanded.push(0);
  for (let i = 0; i < hrp.length; i++) expanded.push(hrp.charCodeAt(i) & 31);
  const mod = bech32Polymod(expanded.concat(values));
  if (mod !== 1 && mod !== 0x2bc830a3) return null;
  return { hrp, data: values.slice(0, -6), spec: mod === 1 ? "bech32" : "bech32m" };
}

function convert5to8(data: number[]): number[] | null {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  for (const v of data) {
    acc = (acc << 5) | v;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      out.push((acc >>> bits) & 0xff);
    }
  }
  if (bits >= 5 || ((acc << (8 - bits)) & 0xff) !== 0) return null;
  return out;
}

export function validateBitcoinAddress(input: string): boolean {
  if (/^bc1/i.test(input)) {
    const dec = decodeBech32(input);
    if (!dec || dec.hrp !== "bc" || dec.data.length < 1) return false;
    const version = dec.data[0]!;
    if (version > 16) return false;
    if ((version === 0 && dec.spec !== "bech32") || (version > 0 && dec.spec !== "bech32m"))
      return false;
    const prog = convert5to8(dec.data.slice(1));
    if (!prog) return false;
    return version === 0
      ? prog.length === 20 || prog.length === 32
      : prog.length >= 2 && prog.length <= 40;
  }
  const payload = decodeBase58Check(input);
  return payload !== null && payload.length === 21 && (payload[0] === 0x00 || payload[0] === 0x05);
}

export function validateWifPrivateKey(input: string): boolean {
  const payload = decodeBase58Check(input);
  if (!payload || payload[0] !== 0x80) return false;
  return payload.length === 33 || (payload.length === 34 && payload[33] === 0x01);
}

export function validateNostrNsec(input: string): boolean {
  const dec = decodeBech32(input);
  if (!dec || dec.hrp !== "nsec" || dec.spec !== "bech32") return false;
  const raw = convert5to8(dec.data);
  return raw !== null && raw.length === 32;
}

export function validateDiscordBotToken(input: string): boolean {
  const parts = input.split(".");
  if (parts.length !== 3) return false;
  const [idPart, tsPart, sigPart] = parts as [string, string, string];
  if (tsPart.length !== 6 || sigPart.length < 27 || sigPart.length > 38) return false;
  const decoded = Buffer.from(idPart, "base64url").toString("utf8");
  return /^\d{17,20}$/.test(decoded);
}

export function isValidIpv4(ip: string): boolean {
  const octets = ip.split(".");
  return octets.length === 4 && octets.every((o) => /^\d{1,3}$/.test(o) && Number(o) <= 255);
}

export function validateUkNhs(input: string): boolean {
  const digits = input.replace(/\D/g, "");
  if (digits.length !== 10 || /^(\d)\1{9}$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < 9; i++) sum += Number(digits[i]) * (10 - i);
  const rem = 11 - (sum % 11);
  if (rem === 10) return false;
  const check = rem === 11 ? 0 : rem;
  return check === Number(digits[9]);
}

export function validateCaSin(input: string): boolean {
  const digits = input.replace(/\D/g, "");
  if (digits.length !== 9 || /^[08]/.test(digits) || /^(\d)\1{8}$/.test(digits)) return false;
  return luhn(digits);
}

export function validateBrCpf(input: string): boolean {
  const digits = input.replace(/\D/g, "");
  if (digits.length !== 11 || /^(\d)\1{10}$/.test(digits)) return false;
  for (const len of [9, 10]) {
    let sum = 0;
    for (let i = 0; i < len; i++) sum += Number(digits[i]) * (len + 1 - i);
    const check = ((sum * 10) % 11) % 10;
    if (check !== Number(digits[len])) return false;
  }
  return true;
}

export function validateUsAbaRouting(input: string): boolean {
  const digits = input.replace(/\D/g, "");
  if (digits.length !== 9) return false;
  const prefix = Number(digits.slice(0, 2));
  const validPrefix =
    (prefix >= 0 && prefix <= 12) ||
    (prefix >= 21 && prefix <= 32) ||
    (prefix >= 61 && prefix <= 72) ||
    prefix === 80;
  if (!validPrefix) return false;
  const d = [...digits].map(Number);
  const sum = 3 * (d[0]! + d[3]! + d[6]!) + 7 * (d[1]! + d[4]! + d[7]!) + (d[2]! + d[5]! + d[8]!);
  return sum % 10 === 0;
}

function icaoCheckDigit(field: string): number {
  const weights = [7, 3, 1];
  let sum = 0;
  for (let i = 0; i < field.length; i++) {
    const code = field.charCodeAt(i);
    const val = code === 60 ? 0 : code <= 57 ? code - 48 : code - 55;
    sum += val * weights[i % 3]!;
  }
  return sum % 10;
}

export function validatePassportMrz(input: string): boolean {
  if (input.length !== 44) return false;
  if (icaoCheckDigit(input.slice(0, 9)) !== Number(input[9])) return false;
  if (icaoCheckDigit(input.slice(13, 19)) !== Number(input[19])) return false;
  if (icaoCheckDigit(input.slice(21, 27)) !== Number(input[27])) return false;
  const composite = input.slice(0, 10) + input.slice(13, 20) + input.slice(21, 43);
  return icaoCheckDigit(composite) === Number(input[43]);
}

const VALIDATORS: Readonly<Record<string, (str: string) => boolean>> = {
  "customer-number": isCustomerNumber,
  "nino-uk": isNationalInsurance,
  "phone-intl": isInternationalPhone,
  "aws-secret-shape": isAwsSecret,
  "literal-password": isLiteralPassword,
  "command-password": isCommandPassword,
  "literal-credential": isLiteralCredential,
  "random-credential": isRandomCredential,
  "prose-password": isProsePassword,
  luhn: isRealCardNumber,
  "aws-key": isRealAwsKey,
  "mynumber-jp": validateMyNumber,
  "phone-jp": validateJapanesePhone,
  "nir-fr": validateFrenchNIR,
  "codice-fiscale-it": validateCodiceFiscale,
  "steuer-id-de": validateGermanIdNr,
  "dni-nie-es": validateSpanishNIF,
  "rrn-kr": validateKoreanRRN,
  "brn-kr": validateKoreanBRN,
  "resident-id-cn": validateChineseID,
  "public-ipv4": (ip: string) => !isReservedIpv4(ip),
  "public-ipv6": (ip: string) => !isReservedIpv6(ip),
  "private-ipv6": isPrivateIpv6,
  "valid-ipv4": isValidIpv4,
  "btc-address": validateBitcoinAddress,
  "wif-private-key": validateWifPrivateKey,
  "nostr-nsec": validateNostrNsec,
  "discord-bot-token": validateDiscordBotToken,
  "uk-nhs": validateUkNhs,
  "ca-sin": validateCaSin,
  "br-cpf": validateBrCpf,
  "us-aba-routing": validateUsAbaRouting,
  "passport-mrz": validatePassportMrz,
};

export function getValidator(name: string): ((str: string) => boolean) | undefined {
  return VALIDATORS[name];
}
