// Kind fuzzer: every kind of personal value, written every way.
//
//   unsampled  no candidate of the kind was masked even written plainly
//   leak       masked written plainly, left in another written form
//   roundtrip  a reply quoting what was sent does not get the text back
//
//   bun proxy/sim/kindfuzz.ts --seeds 20
import "./env.ts";
import { aliases, clearCaches, redactText, setAliasBook } from "../../engine/core.ts";
import { AliasBook } from "../../engine/lib/aliases.ts";
import { planSwapBack } from "../../engine/lib/swap-back.ts";
import { Random } from "./random.ts";
import { RENDERINGS } from "./renderings.ts";
import { option } from "./trials.ts";

// In a template # is a digit, A a capital, a a letter, h a hex digit; {x|y}
// picks one. A pair is the label the kind needs, kept as written, and the
// template: a separator inside one string would collide with an IPv6 "::".
type Spec = string | [label: string, template: string];

const KINDS: Record<string, Spec> = {
  email: "aaaaaa.aaaaaaa@aaaaaaa{.com|.org|.io}",
  "credit-card": "4### #### #### ####",
  ssn: "###-##-####",
  "phone-us": "(###) ###-####",
  "phone-intl": "+4# ## #### ####",
  "phone-e164": "+4###########",
  "phone-jp": "09#-####-####",
  "postal-jp": "〒###-####",
  "mynumber-jp": ["my number ", "############"],
  "nir-fr": ["NIR ", "{1|2}##0{1|5}###########"],
  "codice-fiscale-it": ["codice fiscale ", "AAAAAA##A##A###A"],
  "steuer-id-de": ["steuer-id ", "###########"],
  "dni-es": ["DNI ", "########A"],
  "rrn-kr": ["resident number ", "######-#######"],
  "resident-id-cn": ["身份证 ", "11010119900307####"],
  "date-of-birth": ["date of birth: ", "19##-0#-1#"],
  "customer-number": ["customer number: ", "########"],
  ipv4: "10.##.##.1#",
  "ipv4-public": "8#.1#.##.2#",
  ipv6: "2a0#:hhhh:hhhh::hhhh",
  "ipv6-private": "fd##:hhhh:hhhh::hhhh",
  mac: "hh:hh:hh:hh:hh:hh",
  "aws-account": ["arn:aws:iam::", "############"],
  "azure-tenant": ["/subscriptions/", "hhhhhhhh-hhhh-hhhh-hhhh-hhhhhhhhhhhh"],
  "s3-bucket": ["s3://", "aaaaaaaa-aaaaaa"],
  "internal-host": "aaaaaa##{.internal|.lan|.corp|.local}",
  "tailscale-ip": "100.8#.##.1#",
  "machine-id": ["machine-id: ", "hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh"],
  ssid: ["SSID: ", "Aaaaaaa-Aaaa"],
  "us-bank-account": ["bank account ", "##########"],
  "us-passport": ["passport ", "#########"],
  "uk-nhs": ["NHS number ", "### ### ####"],
  "uk-postcode": ["postcode ", "AA# #AA"],
  "uk-nino": ["national insurance ", "AB ## ## ## {A|C}"],
  "ca-sin": ["SIN ", "### ### ###"],
  "in-pan": ["PAN ", "AAAPA####A"],
  "br-cpf": ["CPF ", "###.###.###-##"],
  "us-aba-routing": ["routing number ", "#########"],
  "titled-name": ["Dr. ", "Aaaaaa Aaaaaaaa"],
  "labeled-name": ["full name: ", "{Maria|James|Priya} Aaaaaaaa"],
  "labeled-user": ["username: ", "aaaaaaaa"],
  "labeled-host": ["hostname: ", "aaaaaaa##"],
  "user-at-host": "aaaaaaa@aaaaa##",
  "home-user": ["/home/", "aaaaaaaa"],
  "street-address": "### Aaaaaaa Street",
  "po-box": "P.O. Box ####",
  "address-de": "Lindenweg ##, 1#### Berlin",
  "address-fr": "## rue Victor Hugo, 69### Lyon",
  "geo-decimal": ["coordinates ", "4#.######, -7#.######"],
};

const ALPHABET: Record<string, string> = {
  "#": "0123456789",
  A: "ABCDEFGHJKLMNPQRSTUVWXYZ",
  a: "bdfgklmnprstvzaeiou",
  h: "0123456789abcdef",
};

function fill(template: string, r: Random): string {
  return template
    .replace(/\{([^}]*\|[^}]*)\}/g, (_, choices: string) => r.pick(choices.split("|")))
    .replace(/[#Aah]/g, (c) => r.pick([...ALPHABET[c]!]));
}

// Labels are literal; only the template is drawn.
function draw(spec: Spec, r: Random): { label: string; value: string } {
  const [label, template] = typeof spec === "string" ? ["", spec] : spec;
  return { label, value: fill(template, r) };
}

// Left unmasked on purpose, by kind and rendering ("unsampled": as first
// written), each with where the engine says so.
const EXPECTED_SKIPS: Array<[kind: string, forms: string, why: string]> = [
  [
    "ipv4-public",
    "sentence quoted single backtick json json-nested suffix prefix underscore dotted " +
      "urlpath path possessive markdown twice",
    "rules.ts pii-ipv4-lone takes a bare line only; elsewhere default-config requireContext",
  ],
  ["ssid", "lower", "rules.ts pii-ssid-line: `ssid: name` in lowercase is code"],
  ["address-de", "lower", "context-rules.ts: a street name starts with a capital"],
  ["address-fr", "lower", "context-rules.ts: a town starts with a capital"],
  ["address-de", "prefix url urlpath path", "context-rules.ts EURO_START: no address is in a path"],
  ["email", "dotted", "misreads.ts UNIT_HOST: systemd name@instance.service"],
  ["user-at-host", "dotted", "misreads.ts UNIT_HOST: systemd name@instance.service"],
  ["user-at-host", "urlpath path", "rules.ts pii-user-at-host: org/name@ is a package, no login"],
  ["titled-name", "lower", "rules.ts pii-titled-name: lowercase is informal enough to miss"],
];
const SKIPPED = new Set(
  EXPECTED_SKIPS.flatMap(([kind, forms]) => forms.split(" ").map((form) => `${kind} ${form}`)),
);
const skipped = new Set<string>();
let skips = 0;

// An unmasked value is a finding unless the table above says it is meant.
function miss(kind: string, form: string, finding: Finding, found: Finding[]): void {
  const skip = `${kind} ${form}`;
  if (!SKIPPED.has(skip)) return void found.push(finding);
  skipped.add(skip);
  skips++;
}

function fresh(seed: number): void {
  clearCaches();
  setAliasBook(new AliasBook(Buffer.alloc(32, seed % 251)));
}

// Forms that put the value inside a word or an address: a label cannot go there
// with it, so a kind that needs one is not written those ways.
const INSIDE = new Set(
  "url urlpath path flag env at prefix suffix dotted percent escaped".split(" "),
);

interface Finding {
  group: string;
  detail: string;
}

function sample(spec: Spec, r: Random): { label: string; value: string } | undefined {
  // A check digit passes about one draw in a hundred.
  for (let i = 0; i < 2000; i++) {
    const made = draw(spec, r);
    if (!redactText(made.label + made.value).text.includes(made.value)) return made;
  }
  return undefined;
}

function trial(kind: string, seed: number, found: Finding[]): number {
  const r = new Random(seed * 131 + kind.length);
  fresh(seed);
  const made = sample(KINDS[kind]!, r);
  if (!made) {
    const detail = JSON.stringify(KINDS[kind]);
    miss(kind, "unsampled", { group: `unsampled ${kind}`, detail }, found);
    return 0;
  }
  let cases = 0;
  for (const [form, render] of RENDERINGS) {
    if (made.label && INSIDE.has(form)) continue;
    cases++;
    fresh(seed);
    // The label travels with the value, as in the text a person writes.
    const text = render(made.label + made.value);
    const sent = redactText(text).text;
    // Encoded personal data is withheld whole: nothing to swap back.
    if (sent.includes("[ithildin: omitted")) continue;
    const detail = `seed ${seed} ${JSON.stringify(text)} -> ${JSON.stringify(sent)}`;
    if (sent.toLowerCase().includes(made.value.toLowerCase())) {
      miss(kind, form, { group: `leak ${kind} / ${form}`, detail }, found);
      continue;
    }
    const back = planSwapBack("reply", sent, aliases(), false).input;
    // A secret's replacement is one-way, so only a stand-in has to come back.
    if (back !== text && !sent.includes("REDACTED"))
      found.push({ group: `roundtrip ${kind} / ${form}`, detail: `${detail} -> ${String(back)}` });
  }
  return cases;
}

const seeds = Number(option("seeds") ?? 20);
const from = Number(option("from") ?? 0);
const found: Finding[] = [];
let cases = 0;
for (let seed = from; seed < from + seeds; seed++)
  for (const kind of Object.keys(KINDS)) cases += trial(kind, seed, found);

const groups = new Map<string, string[]>();
for (const { group, detail } of found) groups.set(group, [...(groups.get(group) ?? []), detail]);
for (const [group, details] of [...groups].sort((a, b) => b[1].length - a[1].length))
  console.log(`${group} x${details.length}: ${details[0]}`);
// An entry nothing needs any more would hide the next leak of that kind.
for (const skip of SKIPPED) if (!skipped.has(skip)) console.log(`stale skip: ${skip}`);
const total = `${cases} cases, ${skips} expected skips`;
console.log(`${total}, ${found.length} findings in ${groups.size} groups`);
process.exit(found.length > 0 ? 1 : 0);
