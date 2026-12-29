import { describe, expect, test } from "bun:test";
import { aliases, redactText } from "../core.ts";
import { planSwapBack } from "./swap-back.ts";
import { labelEdits } from "./label-text.ts";
import { tableEdits } from "./table-text.ts";

const SHEET: Array<[string, string, string[]]> = [
  ["number", "MWO-2026-0009", []],
  ["match_status", "MATCHED", []],
  ["matched_account_number", '="3815602841597733"', ["3815602841597733"]],
  ["matched_cus_acct_num", '="2209153347281"', ["2209153347281"]],
  ["hse_key", '="61537748290415"', ["61537748290415"]],
  ["hse_key_from", "", []],
  ["matched_name", "ZETQUOTEL,QUODOR", ["ZETQUOTEL", "QUODOR"]],
  [
    "matched_address",
    "3817 WEXCOMBE RD APT C, SANDUSKY, OH 44870-2213",
    ["WEXCOMBE", "SANDUSKY", "44870"],
  ],
  ["matched_phone1", "4195553817", ["4195553817"]],
  ["other_candidates", "7351948260173942 (43); 2846173950284617 (20)", ["7351948260173942"]],
  ["entered_account_check", "", []],
  ["updated_by", "Sales Agent", []],
  ["created_by_csr", "Quodor wexcombe 61734", ["wexcombe", "61734"]],
  ["scheduled_date", "2026-12-21", []],
  ["tech_name_id", "InHouse Quodor Zetquotel", ["Zetquotel"]],
  ["customer_account_is_temporary", "Yes", []],
  ["customer_name", "quodor Zetquotel", ["quodor", "Zetquotel"]],
  ["customer_email", "", []],
  ["address_street", "517 Wexcombe", ["Wexcombe"]],
  ["address_unit", "Apt C", ["Apt C"]],
  ["address_city", "Sandusky", ["Sandusky"]],
  ["address_state", "OH", []],
  ["address_zip", "44870", ["44870"]],
  ["address_dwelling_type", "Apartment", []],
  ["data_speed_tier", "ROCKET GIG", []],
  ["data_static_ip_address", "73.118.42.9", ["73.118.42.9"]],
  ["voice_line_1", "4195559042", ["4195559042"]],
  ["equipment_1_serial", "SN7K42QX9913", ["SN7K42QX9913"]],
  ["equipment_1_mac", "A45E60C17B22", ["A45E60C17B22"]],
];

const sheet = (delimiter: string, cell = (value: string) => value) =>
  [SHEET.map(([name]) => name), SHEET.map(([, value]) => cell(value))]
    .map((row) => row.join(delimiter))
    .join("\n");

describe("tables are masked by their column names", () => {
  const quoted = (value: string) => `"${value.replaceAll('"', '""')}"`;
  test.each([
    ["tabs", sheet("\t")],
    ["tabs pasted as four spaces", sheet("    ")],
    ["pipes", sheet(" | ")],
    ["CSV", sheet(",", quoted)],
    ["numbered lines", `1\t${sheet("\t").replace("\n", "\n2\t")}`],
    ["CRLF", sheet("\t").replace("\n", "\r\n")],
  ])("%s", (_, text) => {
    const sent = redactText(text).text;
    for (const [name, , hidden] of SHEET) {
      expect(sent).toContain(name);
      for (const value of hidden) expect([name, sent.includes(value)]).toEqual([name, false]);
    }
    for (const kept of ["MATCHED", "Sales Agent", "2026-12-21", "OH", "Apartment", "ROCKET GIG"])
      expect(sent).toContain(kept);
    expect(planSwapBack("reply", sent, aliases(), false).input).toBe(text);
  });

  test("a later row, a ruled table and a quoted line break", () => {
    const rows = "| customer_name | city | zip |\n|---|---|---|\n| quodor z | Sandusky | 44870 |";
    expect(redactText(rows).text).not.toMatch(/quodor|Sandusky|44870/);
    const csv = 'customer_name,comments,zip\nquodor z,"two\nlines",44870\nzet q,,44871\n';
    expect(tableEdits(csv).map((f) => f.secretValue)).toEqual([
      "quodor z",
      "44870",
      "zet q",
      "44871",
    ]);
  });
});

describe("other ways to write the same table", () => {
  const HIDDEN = /quodor|wexcombe|Sandusky|44870|419\D{0,2}555|2209153347281/i;
  const ROW = ["quodor z", "419-555-2817", "517 Wexcombe", "Sandusky", "44870", "2209153347281"];
  test.each([
    ["snake", "customer_name phone_number street_address city zip_code account_number"],
    ["camel", "customerName phoneNumber streetAddress cityName? zipCode accountNumber"],
    ["Pascal", "CustomerName PhoneNo StreetAddr City PostalCode AcctNo"],
    ["run together", "custname phonenumber streetaddress city zipcode acctnum"],
    ["capitals", "CUSTNAME CELLPHONE ADDRESS1 CITY ZIP ACCTNO"],
    ["dotted", "customer.name contact.phone billing.address billing.city billing.zip account.id"],
    ["bare", "Name Tel Address Town Postcode Acct#"],
    ["Spanish", "Nombre Teléfono Dirección Ciudad Postal Cuenta"],
  ])("%s names", (_, names) => {
    const header = names.replace("cityName?", "city").split(" ").join("\t");
    expect(redactText(`${header}\n${ROW.join("\t")}`).text).not.toMatch(HIDDEN);
  });

  const TITLES = ["Customer Name", "Phone #", "Street Address", "City", "Zip Code", "Acct. No."];
  const pad = (cells: string[], right = false) =>
    cells.map((cell) => (right ? cell.padStart(16) : cell.padEnd(16))).join("  ");
  test.each([
    ["titles", `${TITLES.join("\t")}\n${ROW.join("\t")}`],
    ["semicolons", `${TITLES.join(";")}\n${ROW.join(";")}`],
    ["lined up left", `${pad(TITLES)}\n${pad(ROW)}`],
    ["lined up right", `${pad(TITLES, true)}\n${pad(ROW, true)}`],
    ["a boxed table", `+---+---+\n| ${TITLES.join(" | ")} |\n+---+---+\n| ${ROW.join(" | ")} |`],
    ["a drawn box", `┌──┬──┐\n│ ${TITLES.join(" │ ")} │\n├──┼──┤\n│ ${ROW.join(" │ ")} │`],
    ["bold titles", `| **${TITLES.join("** | **")}** |\n|--|--|\n| ${ROW.join(" | ")} |`],
    ["below a title", `Export, December\n\n${TITLES.join(",")}\n${ROW.join(",")}`],
    ["on its side", TITLES.map((title, i) => `${title}\t${ROW[i]}\t${ROW[i]}`).join("\n")],
    ["a form", TITLES.map((title, i) => `${title}: ${ROW[i]}`).join("\n")],
    ["a bold list", TITLES.map((title, i) => `- **${title}:** ${ROW[i]}`).join("\n")],
    ["a JSON object", JSON.stringify(Object.fromEntries(TITLES.map((t, i) => [t, ROW[i]])))],
    ["JSON numbers", '[{"customerName":"quodor z","zip":44870,"acctNo":2209153347281}]'],
  ])("%s", (_, text) => {
    const sent = redactText(text).text;
    expect(sent).not.toMatch(HIDDEN);
    expect(sent).not.toContain("omitted");
  });
});

describe("formats met outside a sheet", () => {
  const VALUES: Record<string, string> = {
    n: "quodor Zetquotel",
    p: "4195553817",
    a: "517 Wexcombe",
    u: "Apt C",
    c: "Sandusky",
    z: "44870",
    k: "2209153347281",
  };
  test.each([
    ["nauczpk", "Subscriber Name|Svc Address|Apt/Unit|Svc City|Svc Zip|Home Ph|Acct #"],
    ["npaczk", "CUST_NM|CUST_PHN_NBR|SVC_ADDR_LN_1|SVC_CITY_NM|SVC_ZIP_CD|CUST_ACCT_NBR"],
    [
      "naczpk",
      "Account Name|BillingStreet|BillingCity|BillingPostalCode|MobilePhone|AccountNumber",
    ],
    ["naczpn", "Employee|Home Address|City/Town|ZIP+4|Contact Number|Manager"],
    ["npacz", "Last, First|Primary Phone|Mailing Address|City|ZIP"],
    ["npacz", "What is your name?|Best phone to reach you|Your address|Your city|Your zip code"],
    ["npaczk", "Nom du client|Téléphone|Adresse|Ville|Code postal|N° de compte"],
    ["npaczk", "Kundenname|Telefonnummer|Straße|Stadt|PLZ|Kontonummer"],
    ["npaczk", "Cust|Ph|Addr|Cty|Zp|Acct"],
    ["npacz", "Guest|Tel. No.|Street Addr.|Municipality|Post Code"],
    ["nnpz", "fname|lname|phoneNum|zip5"],
    ["kn", "acct_no|acct_holder"],
    ["nap", "Buyer|Deliver To|Call Back #"],
  ])("%s: %s", (kinds, header) => {
    const row = [...kinds].map((kind) => VALUES[kind]!);
    const sent = redactText(`${header.replaceAll("|", "\t")}\n${row.join("\t")}`).text;
    expect(row.filter((value) => sent.includes(value))).toEqual([]);
  });

  const [n, p, z] = [VALUES.n!, VALUES.p!, VALUES.z!];
  test.each([
    ["stacked", `Name\n${n}\nPhone\n${p}\nZip\n${z}`],
    ["one line", `Name: ${n}, Phone: ${p}, Zip: ${z}`],
    ["YAML", `- customer_name: ${n}\n  zip: ${z}\n  phone: ${p}`],
    ["SQL", `INSERT INTO c (customer_name, phone, zip) VALUES ('${n}', '${p}', '${z}');`],
    ["Python", `{'customer_name': '${n}', 'phone': '${p}', 'zip': '${z}'}`],
    ["NDJSON", `{"customer_name":"${n}","zip":"${z}"}\n{"phone":"${p}","zip":"${z}"}`],
    [
      "HTML",
      `<tr><th>Customer Name</th><th>Phone</th><th>Zip</th></tr>` +
        `<tr><td>${n}</td><td>${p}</td><td>${z}</td></tr>`,
    ],
    ["XML", `<customer><name>${n}</name><phone>${p}</phone><zip>${z}</zip></customer>`],
    [
      "columns and rows",
      `{"columns":["customer_name","phone","zip"],"rows":[["${n}","${p}",${z}]]}`,
    ],
    [
      "a column profile",
      `cust_name  9120 [('${n}', 31), ('', 4)]\nhome_phone 88 [('${p}', 9)]\nzip 7 [('${z}', 2)]`,
    ],
  ])("%s", (_, text) => {
    const sent = redactText(text).text;
    expect([n, p, z].filter((value) => sent.includes(value))).toEqual([]);
    expect(sent).not.toContain("omitted");
  });
});

describe("leaves alone", () => {
  test.each([
    ["a package list", "name\tversion\tsize\nzlib\t1.3.1\t44870"],
    ["a symbol table", "address\tsymbol\tsize\n0x836a824\tmain\t12"],
    ["a column list in code", "const { customer_name, city, zip } = row;\nreturn [a, b, c];"],
    ["prose", "The customer name, city, and zip are kept.\nThen one, two, and three."],
    ["indented code", "    name: string;\n    city: string;\n    zip: string;"],
    ["a header alone", "customer_name\tcity\tzip"],
    ["a type", "customer_name: string;\ncity: City;\nzip: Zip;"],
    ["an object in code", "customer_name: row.name,\ncity: row.city,\nzip: getZip(row)"],
    [
      "columns listed in code",
      '  "customer_name", "home_phone",\n  "service_city", "customer_email",',
    ],
    ["columns mapped in code", 'x = {"cust_city": "service_city", "cust_name": "customer_name"}'],
    ["how many had each", "{'zip': 2313, 'address': 2251, 'name': 2151, 'new: house key': 781}"],
    ["totals by column", "  hse_key       2623\n  account       2356\n  hse_key       2372"],
    [
      "totals in a table",
      "| Orders with an account | 2,356 |\n| Orders with a house key | 2,372 |",
    ],
    ["constants", "ADDRESS_FUZZY = 0.25        # share of words\nNAME_FUZZY = 0.5   # same"],
    ["ordinals", '"STREET": "ST", "FIRST": "1ST", "SECOND": "2ND"'],
    [
      "a list",
      "1. Keep it for addresses, email and equipment.\n2. Look up numbers too, then stop.",
    ],
    [
      "columns told in words",
      "    FOUND      account found, safe to use\n    MAYBE      likely, a person must decide",
    ],
    ["a glossary", "address   where the customer lives\nphone     how to reach them"],
    ["shapes", "home_phone 88 [('9999999999', 9)]\naddr1 7 [('9999 XXXXXX XX', 2)]"],
    ["a server's settings", "address: localhost:8080\nip: 127.0.0.1\nname: web"],
    ["a process list", "NAME      STATUS    IP\nweb       Running   none"],
    ["a call", "save(customer_name, city, zip)\nload(first, second, third)"],
    ["a role", "sso_region\tsso_role_name\nus-east-1\tSampleRole"],
    ["an enum", 'const Field = { NAME: "NAME", LAST_NAME: "LAST_NAME", CITY: "CITY" };'],
    ["a schema", "customer_name|city|zip\ntext|varchar|integer"],
    ["an unclosed quote", 'customer_name,city,zip\n"open, still'],
  ])("%s", (_, text) => expect([...tableEdits(text), ...labelEdits(text, () => {})]).toEqual([]));

  test("but not what only looks like it", () => {
    const hidden = (text: string) => tableEdits(text).map((f) => f.secretValue);
    // A cell that names a column does not end the table.
    const source = "customer_name\tzip\tmatched_on\nquodor z\t44870\thome_phone\nzet q\t44871\tx";
    expect(hidden(source)).toEqual(["quodor z", "44870", "zet q", "44871"]);
    expect(hidden("1. Full name\t2. City, State ZIP\t3. Phone\nquodor z\tx\t4195553817")).toContain(
      "4195553817",
    );
    const long = "What is the best phone number to reach you\tName\n4195553817\tquodor z";
    expect(hidden(long)).toContain("quodor z");
    expect(hidden("customer_name\taddress\nquodor z\told mill road")).toContain("old mill road");
  });

  test("a large table and large prose are quick", () => {
    const started = performance.now();
    const row = `\n${SHEET.map(([, value]) => value).join("\t")}`;
    tableEdits(sheet("\t") + row.repeat(5_000));
    tableEdits("a name, a phone, and an address by the city\n".repeat(20_000));
    expect(performance.now() - started).toBeLessThan(2_000);
  });
});
