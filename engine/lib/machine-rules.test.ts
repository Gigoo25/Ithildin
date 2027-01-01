import { describe, expect, it } from "bun:test";
import { redactText } from "../core.ts";
import { scan } from "./rules.ts";

const values = (text: string, id: string) =>
  scan(text)
    .filter((f) => f.ruleId === id)
    .map((f) => text.slice(f.start, f.end));

// Each text with the value its rule takes from it, or "" for none.
function check(id: string, cases: [string, string][]): void {
  for (const [text, value] of cases)
    expect({ text, found: values(text, id) }).toEqual({ text, found: value ? [value] : [] });
}

const V4 = "81.2.69.142";
const V6 = "2a02:a45f:7c1e:1:9d3a:4bff:fe21:77c4";
const KEY = `ssh-ed25519 AAAA${"C3NzaC1lZDI1NTE5AAAAIB".repeat(3)}`;

describe("a machine's addresses", () => {
  it("takes a public address by where a log or a listing puts it", () => {
    check("pii-ipv4-public-log", [
      [`${V4} - - [10/Oct/2026:13:55:36 +0000] "GET / HTTP/1.1" 200 12`, V4],
      [`Accepted publickey for root from ${V4} port 50122 ssh2`, V4],
      [`    inet ${V4}/24 brd 81.2.69.255 scope global eth0`, V4],
      [`NOTICE [sshd] Ban ${V4}`, V4],
      [`client ::ffff:${V4} connected`, V4],
      ["    inet 127.0.0.1/8 scope host lo", ""],
      [`upgraded to ${V4} today`, ""],
    ]);
  });

  it("takes a global IPv6 address with no label, and not what only has colons", () => {
    check("pii-ipv6-public", [
      [`connect to ${V6} failed`, V6],
      ["listening on [2a02:a45f:7c1e::1]:443", "2a02:a45f:7c1e::1"],
      ["nameserver 2606:4700:4700::1111", ""],
      ["route 2001:db8::1 is for documentation", ""],
      ["at 2026:10:31 and 23:59:59", ""],
      ["use 2abc::zip;", ""],
    ]);
  });

  it("takes a private IPv6 address with a path or a port behind it", () => {
    check("pii-ipv6-private", [
      ["rsync a root@fd3c:91aa:7::5:/srv", "fd3c:91aa:7::5"],
      ["fd3c:91aa:7:1:2:3:4:5:8080", "fd3c:91aa:7:1:2:3:4:5"],
    ]);
  });
});

describe("a machine's names", () => {
  it("takes the host of a shell prompt and a remote path", () => {
    check("pii-prompt-host", [
      ["marlies@kelderkast:~$ ls", "kelderkast"],
      ["[marlies@kelderkast src]$ ls", "kelderkast"],
      ["marlies@kelderkast ~/src $ make", "kelderkast"],
      ["marlies@kelderkast:/srv/data", "kelderkast"],
      ["marlies@web:~$ ls", ""],
      ["npm i left-pad@latest", ""],
      ["image@sha256:/x", ""],
    ]);
  });

  it("takes the host given to ssh and the one in a key's comment", () => {
    check("pii-ssh-host", [
      ["ssh marlies@kelderkast uptime", "kelderkast"],
      ["ssh -p 2222 marlies@kelderkast", "kelderkast"],
      [`${KEY} marlies@kelderkast`, "kelderkast"],
      ["ssh -T git@github.com", ""],
      ["ssh root@router", ""],
    ]);
  });

  it("takes an internal name together with the company's domain", () => {
    check("pii-internal-host-domain", [
      ["ping db7.corp.vantelor.com", "db7.corp.vantelor.com"],
      ["see docs.internal.example.com", ""],
      ["import com.vantelor.internal.util.Foo", ""],
    ]);
    expect(redactText("ping db7.corp.vantelor.com").text).not.toContain("vantelor");
  });

  it("takes a cloud machine's name, whose digits are its address", () => {
    check("pii-cloud-host", [
      ["ip-10-32-7-61.eu-west-1.compute.internal", "ip-10-32-7-61"],
      ["ec2-81-2-69-142.compute-1.amazonaws.com", "ec2-81-2-69-142"],
      ["zip-10-32-7-61", ""],
    ]);
    expect(redactText("up: ip-10-32-7-61.ec2.internal").text).not.toContain("32-7-61");
  });
});

describe("whose home, network and place it is", () => {
  it("takes the whole of a dotted or accented login in a home path", () => {
    check("pii-home-user", [
      ["C:\\Users\\Jorn.Hakvoort\\Documents", "Jorn.Hakvoort"],
      ["C:\\Users\\j.hakvoort\\x", "j.hakvoort"],
      ["/home/zofia.wrobel/src", "zofia.wrobel"],
      ["/home/bräuning/src", "bräuning"],
      ["/home/brantwell.json", "brantwell"],
      ["/home/ubuntu/src", ""],
      ["/home/runner/work", ""],
    ]);
  });

  it("leaves a login every machine has, and the word it is", () => {
    const text = "/home/node/app runs on node 22, /home/user/x is the user's";
    expect(redactText(text).text).toBe(text);
  });

  it("takes an unquoted network name, and not a type or a status", () => {
    check("pii-ssid-line", [
      ["\tSSID: Brummelhof 24", "Brummelhof 24"],
      ["    SSID 1 : Brummelhof24", "Brummelhof24"],
      ["ssid=Brummelhof24", "Brummelhof24"],
      ["ssid: string", ""],
      ["ssid=ssid,", ""],
      ["SSID: hidden", ""],
    ]);
    check("pii-ssid-inline", [
      ["joined SSID: Brummelhof-Boven.", "Brummelhof-Boven"],
      ['{"log":"SSID: Brummelhof24"}', "Brummelhof24"],
      ["enter the SSID: Pre-shared keys come later", ""],
      ["the SSID: Wi-Fi networks have one", ""],
    ]);
    check("pii-ssid-connect", [
      ["nmcli dev wifi connect Brummelhof24 password x", "Brummelhof24"],
      ["nmcli dev wifi connect 'Brummelhof 24'", "Brummelhof 24"],
      ['nmcli dev wifi connect "$SSID"', ""],
    ]);
  });

  it("takes both halves of a position whose labels have no colon", () => {
    for (const text of [
      "lat 52.0907374 lon 5.1214201",
      "Latitude 52.0907374, Longitude 5.1214201",
    ]) {
      check("pii-geo-labeled-lat", [[text, "52.0907374"]]);
      check("pii-geo-labeled-lon", [[text, "5.1214201"]]);
    }
    check("pii-geo-labeled-lat", [["p50 lat 12.53 ms", ""]]);
  });

  it("takes a machine id whose label has a space", () => {
    const id = "3f1c9a7e52b84d06a1e7c35b90d24f68";
    check("pii-machine-id", [[`      Machine ID: ${id}`, id]]);
  });

  it("looks for a context label of several words", () => {
    check("pii-mynumber-jp", [
      ["my number 123456789018", "123456789018"],
      ["order 123456789018", ""],
    ]);
  });
});
