// What a column, a form label or a JSON key says its value is. Written any way
// people write one: customer_name, CustomerName, CUSTNAME, "Cust. Name", "Phone #".
export type Kind =
  | "person"
  | "email"
  | "phone"
  | "mac"
  | "ip"
  | "serial"
  | "postal"
  | "address"
  | "unit"
  | "city"
  | "account"
  | "key"
  | "birth"
  | "national"
  | "geo";

// Each word a header may use, under the one the rules below ask for.
const SAME: Record<string, string> = {
  customer:
    "customer cust client patient subscriber subscribers member guest buyer cliente kunde kunden",
  name: "name names nm nme nombre nom nome",
  whole:
    "fname lname fullname surname lastname firstname apellido apellidos nachname vorname prenom",
  part: "first last middle maiden given family full sur",
  role:
    "contact holder employee emp person tech technician owner tenant billing bill shipping ship " +
    "recipient sender site agent csr rep matched spouse guardian applicant resident occupant " +
    "installer driver user assigned assignee manager supervisor",
  email: "email emails correo courriel",
  phone:
    "phone phones telephone tel mobile cell cellphone fax voice msisdn telefono handy telefon " +
    "rufnummer ph tn",
  address: "address addresses addr addrs direccion adresse indirizzo residence",
  street: "street strase straat strasse calle rue",
  unit: "unit apt apartment suite ste",
  city: "city cty town ciudad ville stadt municipality",
  postal: "zip zp postalcode zipcode postleitzahl postal postcode plz",
  account: "account accounts acct accts acc accnt candidates cuenta konto compte",
  number: "number numbers num nbr no nr nummer numero id ids",
  mac: "mac",
  ip: "ip ipv4",
  serial: "serial serials sn",
  birth: "birth dob birthdate birthday born",
  national: "ssn sin nino passport taxid tin",
  license: "license licence",
  geo: "latitude longitude lat lng lon",
  by: "by",
  house: "hse house",
  key: "key",
  // `customer_account_type` and `entered_account_check` describe an account
  // and hold none.
  describes:
    "is type status check ok temporary date time at changed lookup rings count total from " +
    "verified score reason location note notes template format length order group sort size " +
    "version file path host hosts class method domain sent valid provider",
};
const MEANS = new Map(
  Object.entries(SAME).flatMap(([mean, words]) => words.split(" ").map((word) => [word, mean])),
);
// Short words are read alone but not inside a longer one: "nominal", "taction".
const JOINABLE = new Map<string, string[]>();
for (const word of [...MEANS.keys(), "mail", "line", "code"])
  if (word.length > 3 || /^(?:zip|mac|tel|num|sur|ssn|dob|apt|no|id|ip|hse|key)$/.test(word))
    JOINABLE.set(word[0]!, [...(JOINABLE.get(word[0]!) ?? []), word]);

// `customername` and `ACCTNUM` as their words, or undefined when some part of
// it is no header word.
function unjoined(word: string): string[] | undefined {
  if (word.length > 32) return undefined;
  const best: Array<string[] | undefined> = [[]];
  for (let at = 0; at < word.length; at++) {
    const before = best[at];
    if (!before) continue;
    for (const part of JOINABLE.get(word[at]!) ?? []) {
      const end = at + part.length;
      if (!word.startsWith(part, at)) continue;
      if (!best[end] || before.length + 1 < best[end].length) best[end] = [...before, part];
    }
  }
  return best[word.length];
}

// Which of someone's names or phones it is, not whose or what.
const SAYS_LITTLE = new Set(
  (
    "my your you the best preferred primary secondary main legal alt alternate alternative " +
    "current previous new old optional required svc service home work daytime evening de du of"
  ).split(" "),
);

function meanings(header: string): string[] {
  const words = header
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .replace(/ß/g, "ss")
    .replace(/\bd\.?o\.?b\b\.?/gi, "dob")
    .replace(/\bpost code\b/gi, "postcode")
    .replace(/\bcall ?back\b/gi, "phone")
    // "What is your name?", "Best phone to reach you".
    .replace(/^\s*what(?:'s| is| are)\b/i, "")
    .replace(/\b(?:to reach you|please|enter|provide)\b/gi, "")
    .replace(/\bn[°º]/gi, "number")
    .replace(/([a-z\d])([A-Z])/g, "$1 $2")
    .replace(/([A-Z])([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .replace(/\be[ -]?mail/g, "email")
    .replace(/#/g, " number ")
    .split(/[^\p{L}\p{N}]+/u)
    // `phone1` and `address2` are numbered, `ipv4` is not.
    .map((word) => (MEANS.has(word) ? word : word.replace(/^(\p{L}+)\d{1,2}$/u, "$1")))
    .filter((word) => word && !/^\d+$/.test(word) && !SAYS_LITTLE.has(word));
  return words.flatMap((word) => {
    const mean = MEANS.get(word);
    // Any other word is marked, or `role_name` would read as the group above.
    const other = (part: string) => MEANS.get(part) ?? `=${part}`;
    return mean ? [mean] : (unjoined(word)?.map(other) ?? [other(word)]);
  });
}

// "name" is anything's name until a neighbour says it is a person's.
function kindOf(header: string): Kind | "name" | undefined {
  const words = meanings(header);
  const last = words.at(-1);
  const has = (...wanted: string[]) => wanted.some((word) => words.includes(word));
  if (!last) return undefined;
  // A sentence that happens to hold a header's word.
  if (words.length > 6) return undefined;
  if (has("birth")) return /time/i.test(header) ? undefined : "birth";
  // `created_by`, `created_by_csr`, `provisioned_by_name_time`.
  // `aria-labelledby` names an element.
  if (/(?:ed|en|ld|ne|de)[ _.-]?by(?![a-z])/i.test(header))
    return /^aria/i.test(header) ? undefined : "person";
  if (has("describes")) return undefined;
  for (const kind of ["email", "phone", "mac", "ip", "serial", "national", "postal"] as const)
    if (has(kind)) return kind;
  // A package has a license; a driver's has a number.
  if (has("license") && has("role", "number")) return "national";
  if (/contact[ _.-]*(?:number|num|no|#)/i.test(header)) return "phone";
  if (has("geo")) return "geo";
  if (has("city")) return "city";
  // An OAuth client is a program.
  if (/oauth|^client[ _-]?name$/i.test(header)) return undefined;
  if (has("account") && /holder|owner/i.test(header)) return "person";
  if (has("name", "whole") && has("customer", "role", "account", "part", "whole")) return "person";
  if (has("street", "address")) return has("unit") ? "unit" : "address";
  if (last === "unit") return "unit";
  if (has("house") && last === "key") return "key";
  if (has("account") || (has("customer") && last === "number")) return "account";
  if (words.length > 1 && words.every((word) => word === "part")) return "person";
  if (words.every((word) => ["name", "part"].includes(word))) return "name";
  if (words.every((word) => ["customer", "role", "=on", "=to", "=deliver"].includes(word)))
    return "name";
  return undefined;
}

const SAYS_PEOPLE = new Set<unknown>([
  "person",
  "email",
  "phone",
  "address",
  "postal",
  "account",
  "birth",
  "national",
]);

// Names read together: "Name" and "Customer" are a person's beside a phone or
// an address, and a package's or a company's elsewhere. A unit beside no
// address is a unit of measure.
export function kindsOf(headers: readonly string[]): Array<Kind | undefined> {
  const kinds = headers.map(kindOf);
  // A server has an address and a name too.
  const machine = kinds.includes("ip") || kinds.includes("mac");
  const people = kinds.some((kind) => SAYS_PEOPLE.has(kind) && !(machine && kind === "address"));
  return kinds.map((kind) => {
    if (kind === "name") return people ? "person" : undefined;
    return kind === "unit" && !people ? undefined : kind;
  });
}

const PATTERNS: Record<Kind, { ruleId: string; pick: RegExp }> = (() => {
  // Up to eight words and no sentence: a name, a business, a login.
  const letters = new RegExp(
    String.raw`^(?=[^]*\p{L}{2})(?![^]*\p{Ll}{3}[.:]$)[\p{L}\d][\p{L}\p{M}\d.,'’&/#_-]*` +
      String.raw`(?:\s+[\p{L}\p{M}\d.,'’&/#()_-]+){0,7}$`,
    "gu",
  );
  return {
    person: { ruleId: "pii-labeled-name-column", pick: letters },
    city: { ruleId: "pii-column-address", pick: letters },
    // Words apart, so `localhost:8080` and `0x836a824` are not streets.
    address: {
      ruleId: "pii-column-address",
      pick: /^(?!0x|0?\.\d)(?=[^]*\p{L})(?=\S+\s+\S)[^[\]{}<>*="|`]{3,160}$/gu,
    },
    unit: { ruleId: "pii-column-address", pick: /^(?=[^]*[\d\s])[\p{L}\d#. -]{3,24}$/gu },
    email: { ruleId: "pii-column-email", pick: /[^\s@,;<>"'|]+@[^\s@,;<>"'|]+/g },
    phone: {
      ruleId: "pii-column-phone",
      pick: /(?<![\w.])(?!\d+\.\d+(?![\d.]))\+?(?:[ ().-]{0,2}\d){7,15}(?!\w)/g,
    },
    mac: { ruleId: "pii-column-mac", pick: /(?<!\w)[\da-f]{2}(?:[:.-]?[\da-f]{2}){5}(?!\w)/gi },
    ip: {
      ruleId: "pii-column-ip",
      pick: /(?<![\w.])(?!127\.|0\.0\.0\.0|255\.)\d{1,3}(?:\.\d{1,3}){3}(?![\w.])/g,
    },
    serial: { ruleId: "pii-column-serial", pick: /^(?=[^]*\d)[\w-]{5,}$/g },
    postal: { ruleId: "pii-column-postal", pick: /^(?=[^]*\d)[A-Z\d][A-Z\d -]{3,9}$/gi },
    // Several to a cell: `8158100143347111 (43); 8158100142060053 (20)`.
    account: {
      ruleId: "pii-column-account",
      pick: /(?<![\w-])[A-Z]{0,4}-?\d(?:[ -]?\d){5,}(?![\w-])/gi,
    },
    // Long enough not to be how many house keys there are.
    key: { ruleId: "pii-column-account", pick: /^(?!\d{1,5}$)(?=[^]*\d)[\w -]{4,40}$/g },
    birth: { ruleId: "pii-column-birth", pick: /^(?=[^]*\d)[^]{6,24}$/g },
    national: { ruleId: "pii-column-ssn", pick: /^(?=[^]*\d)[\w -]{6,20}$/g },
    geo: { ruleId: "pii-column-geo", pick: /-?\d{1,3}\.\d{3,}/g },
  };
})();

// Said in a personal column without being anyone's, a type in a schema included.
const NOBODY = new RegExp(
  String.raw`^(?:n\/?a|none|null|nil|unknown|yes|no|true|false|same|other|pending|not entered|` +
    String.raw`sales agent|agent|system|admin|user|customer|string|str|text|varchar|char|integer|` +
    String.raw`int|bool|boolean|value|string_value|username|anonymous|` +
    String.raw`number|date|required|optional|\d+(?:st|nd|rd|th)|-+)(?:\(\d+\))?$`,
  "i",
);

// A column's own name standing where a value would: a list of columns in code.
export const isColumnName = (value: string) =>
  /^[a-z]+(?:_[a-z\d]+)+$/.test(value) && kindsOf([value, "phone"])[0] !== undefined;

// `{'zip': 2313, 'name': 2151}` says how many had each. No name is a number.
export function areCounts(kinds: Array<Kind | undefined>, values: string[]): boolean {
  return (
    kinds.some((kind) => kind === "person" || kind === "email") &&
    values.every((value) => /^\d{1,6}$/.test(value))
  );
}

// "where the customer lives", "address (spelled differently)": what a column
// holds, told in words. A street can be in small letters too: "old mill road".
const TOLD = /^(?=[^]*(?:\(|\b(?:the|where|that|which|but|is|not|has|differs)\b))[^\d\p{Lu}]+$/u;
// `9999 XXXXXX XX`: the shape of a value, which someone printed to hide it.
const SHAPE = /^(?=[^]*[9X]{3})[9X\W_]{5,}$/;

export interface Picked {
  ruleId: string;
  value: string;
  at: number;
}

// What to mask in a value standing under a name of this kind.
export function pickValues(kind: Kind, value: string): Picked[] {
  if (NOBODY.test(value) || SHAPE.test(value) || isColumnName(value)) return [];
  if (kind === "address" && TOLD.test(value)) return [];
  const { ruleId, pick } = PATTERNS[kind];
  return [...value.matchAll(pick)].map((match) => ({ ruleId, value: match[0], at: match.index }));
}
