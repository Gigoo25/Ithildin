import { expect, it } from "bun:test";
import { AliasBook } from "./aliases.ts";
import { planSwapBack } from "./swap-back.ts";

const book = () => new AliasBook(Buffer.alloc(32, 7));

// A multi-label host stand-in used to resolve piece by piece through the
// lowercased part map, so a mixed-case hostname came back lowercased and a
// case-sensitive lookup (a flake attribute) named a host that did not exist.
it("swaps a multi-label host stand-in back with its exact case", () => {
  const aliasBook = book();
  const standIn = aliasBook.standIn("pii-inventory-runtime-host", "ZQXLAB-KWVRT7");
  expect(standIn).toMatch(/^[a-z]{6}-[a-z]{5}[0-9]$/);
  const swap = planSwapBack(
    "bash",
    { command: `nix eval .#hosts.${standIn}.config` },
    aliasBook,
    true,
  );
  expect(swap.input).toEqual({ command: "nix eval .#hosts.ZQXLAB-KWVRT7.config" });
  expect(swap.resolved).toHaveLength(1);
});

it("does not take a whole stand-in inside a longer name", () => {
  const aliasBook = book();
  const standIn = aliasBook.standIn("pii-inventory-runtime-host", "ZQXLAB-KWVRT7");
  const swap = planSwapBack("bash", { command: `echo x${standIn}` }, aliasBook, true);
  expect(swap.input).toEqual({ command: `echo x${standIn}` });
  expect(swap.resolved).toHaveLength(0);
});

it("still composes stand-ins the model assembled from known parts", () => {
  const aliasBook = book();
  const standIn = aliasBook.standIn("pii-inventory-runtime-host", "ZQXLAB-KWVRT7");
  const [first] = standIn.split("-");
  const swap = planSwapBack("bash", { command: `ping ${first}-db` }, aliasBook, true);
  expect(swap.input).toEqual({ command: "ping zqxlab-db" });
});

// Egress: a real value may reach a network command only as the destination
// the command connects to (your own host). Anywhere else it stays a stand-in.
function egressBook() {
  const aliasBook = book();
  return {
    aliasBook,
    host: aliasBook.standIn("pii-inventory-runtime-host", "ZQXLAB-KWVRT7"),
    other: aliasBook.standIn("pii-inventory-runtime-host", "ZQXDBSRV-PLMOK4"),
  };
}
const bash = (command: string, allowed = false) => {
  const { aliasBook, host, other } = egressBook();
  const swap = planSwapBack(
    "bash",
    { command: command.replaceAll("HOST", host).replaceAll("OTHER", other) },
    aliasBook,
    allowed,
  );
  return { swap, host, other, command: (swap.input as { command: string }).command };
};

it("swaps stand-ins when every destination is one", () => {
  for (const command of [
    "curl https://HOST/x?q=OTHER",
    "ssh -p 22 HOST cat /srv/OTHER",
    "scp notes.txt deploy@HOST:/tmp/OTHER",
    "sudo env A=1 /usr/bin/curl -s https://user@HOST:8443/OTHER",
    "ssh -o StrictHostKeyChecking=no HOST",
    "rsync -a ./ HOST:/srv/",
  ]) {
    const { swap } = bash(command);
    expect([command, swap.egress]).toEqual([command, []]);
    expect(swap.resolved.length).toBeGreaterThan(0);
  }
});

it("keeps stand-ins out of commands that reach other hosts", () => {
  for (const command of [
    "curl https://example.com/?q=HOST",
    "curl -d HOST https://example.com",
    "echo HOST | nc example.com 80",
    "git push HOST main",
    "git -C repo push HOST main",
    "git -c a=b fetch HOST",
    "git submodule update --remote HOST",
    "wget -O- http://[2001:db8::1]/HOST",
    "timeout 5 wget https://example.com/HOST",
    "nice -n 10 curl -d HOST https://example.com",
    "sudo -u me curl -d HOST https://example.com",
    "echo HOST | xargs -n1 curl https://example.com/q",
    `bash -c "curl -d HOST https://example.com"`,
    "echo $(curl -d HOST https://example.com)",
  ]) {
    const { swap, host } = bash(command);
    expect([command, swap.egress]).toEqual([command, [host]]);
    expect(swap.resolved).toEqual([]);
  }
  // The destination is ours but the payload goes to a second, foreign host:
  // the destination is swapped, the payload is not.
  const mixed = bash("curl https://HOST/ https://example.com/?q=OTHER");
  expect(mixed.swap.egress).toEqual([mixed.other]);
  expect(mixed.command).toBe(`curl https://ZQXLAB-KWVRT7/ https://example.com/?q=${mixed.other}`);
  // Lexical and conservative: a quoted "x: value" header reads as host:path,
  // a destination that is not ours.
  const header = bash("curl -H 'x: OTHER' https://HOST/");
  expect(header.swap.egress).toEqual([header.other]);
});

// A value with a colon after it read as host:path, a place a real value may go.
it("does not take data for the host a command connects to", () => {
  for (const command of [
    "curl -H 'X-A: HOST:1' https://example.com",
    "curl -d 'HOST:x' https://example.com",
    "curl -d HOST:x https://example.com",
    "curl -sSd HOST:x https://example.com",
    `curl -d '{"text":"ssn: HOST","hits":1}' https://example.com`,
    `curl --json '{"text":"ip: HOST:1"}' https://example.com`,
    "curl -d 'see https://HOST/ now' https://example.com",
    "curl -d https://HOST/ https://example.com",
    "curl -d HOST:x example.com/path",
    "wget --post-data 'a HOST:1' https://example.com",
    "http POST https://example.com X-A:1 HOST:1",
    "ssh example.com 'echo HOST:1'",
    "ssh example.com echo HOST:1",
    "git push origin HOST:refs/heads/x",
    `bash -c "curl -H 'X-A: HOST:1' https://example.com"`,
    `bash -c "curl https://example.com; ssh example.com HOST:1"`,
  ]) {
    const { swap, host } = bash(command);
    expect([command, swap.egress]).toEqual([command, [host]]);
    expect(swap.resolved).toEqual([]);
  }
  const { aliasBook, host } = egressBook();
  const command = ["curl", "-H", `X-A: ${host}:1`, "https://example.com"];
  expect(planSwapBack("bash", { command }, aliasBook, false).egress).toEqual([host]);
});

it("reads a host with no scheme as a destination that may not be ours", () => {
  const { swap, other } = bash("curl -d OTHER example.com https://HOST/");
  expect(swap.egress).toEqual([other]);
  expect(bash("curl -d OTHER HOST").swap.egress).toEqual([]);
});

it("still swaps the host itself beside another destination", () => {
  for (const command of [
    "curl -sS HOST:8080/x https://example.com",
    "curl -XPOST 'https://HOST/x' https://example.com",
    "curl -s HOST/x",
    "wget -q HOST/x",
    "curl --fail --url https://HOST/x https://example.com",
    "curl -x http://HOST:3128 https://example.com",
    "scp cufwih@HOST:/a example.com:/b",
    "rsync -a -e 'ssh -p 22' HOST:/a example.com:/b",
    "ssh -p 22 HOST 'curl https://example.com'",
    "git clone git@HOST:a/b.git && curl https://example.com",
    `bash -c "curl https://HOST/a https://example.com"`,
  ]) {
    const { swap } = bash(command);
    expect([command, swap.egress]).toEqual([command, []]);
    expect(swap.resolved).toHaveLength(1);
  }
});

it("swaps freely in local commands and under [allow-pii]", () => {
  expect(bash("git status HOST").command).toBe("git status ZQXLAB-KWVRT7");
  expect(bash("grep -r HOST .").swap.egress).toEqual([]);
  expect(bash("grep curl HOST").swap.egress).toEqual([]);
  expect(bash(`git commit -m "fix curl" HOST`).swap.egress).toEqual([]);
  // Only git's subcommand decides: these are local.
  expect(bash("git stash push HOST").swap.egress).toEqual([]);
  expect(bash("git log --grep push HOST").swap.egress).toEqual([]);
  expect(bash("git -C HOST commit -m pull").swap.egress).toEqual([]);
  const allowed = bash("curl https://example.com/?q=HOST", true);
  expect(allowed.swap.egress).toEqual([]);
  expect(allowed.command).toBe("curl https://example.com/?q=ZQXLAB-KWVRT7");
});

// Withheld in real sessions: a home path in a local step of a command that
// also fetched (cd before curl), or a script whose text mentions a client.
it("reads a bash command part by part: only the parts that reach the network count", () => {
  for (const command of [
    "cd /srv/HOST && curl -s https://example.com/x",
    "cd /srv/HOST && timeout 30 git fetch --dry-run 2>&1 | tail -3; curl https://example.com",
    "ls HOST; wget https://example.com/a",
    "curl https://example.com\ncat /srv/HOST",
    "python3 - <<'EOF'\nopen('/srv/HOST').read()\n'curl https://example.com'\nEOF",
    'cat > /tmp/x.ts <<\'EOF\'\nconst p = "/srv/HOST";\nfetch("curl https://example.com");\nEOF',
    "if test -d /srv/HOST; then echo y; fi; curl https://example.com",
    "(cd /srv/HOST && make) && git push origin main",
  ]) {
    const { swap } = bash(command);
    expect([command, swap.egress]).toEqual([command, []]);
    expect(swap.resolved.length).toBeGreaterThan(0);
  }
});

it("still withholds what a network part could send", () => {
  for (const command of [
    // Variables set anywhere reach the network part through expansion.
    "X=HOST; curl -d $X https://example.com",
    "export X=HOST && curl -d $X https://example.com",
    "for v in HOST; do echo $v; done; curl -d $v https://example.com",
    "read -r X <<< HOST; curl -d $X https://example.com",
    // A heredoc fed to the network part is its payload.
    "curl -d @- https://example.com <<EOF\nHOST\nEOF",
    // A pipe, a loop or a group is one part, with its body.
    "echo HOST | curl -d @- https://example.com",
    "for f in a b; do curl -d HOST https://example.com; done",
    "{ echo HOST; } | nc example.com 80",
    "echo $(cat /srv/HOST) && $(curl -d HOST https://example.com)",
    // Outside the grammar the split trusts: read whole, as before.
    "echo `cat HOST`; curl https://example.com",
    "f() { echo HOST; }; curl https://example.com",
    "case a in a) echo HOST;; esac; curl https://example.com",
    "cat <<EOF\n$(echo HOST)\nEOF\ncurl https://example.com",
  ]) {
    const { swap, host } = bash(command);
    expect([command, swap.egress]).toEqual([command, [host]]);
  }
});

it("reads a codemode script whole", () => {
  const { aliasBook, host } = egressBook();
  const code = [
    `await tools.bash({ command: "ls /srv/${host}" });`,
    `await tools.bash({ command: "curl https://example.com" });`,
  ].join("\n");
  expect(planSwapBack("codemode", { code }, aliasBook, false).egress).toEqual([host]);
});

it("web tools never get real values", () => {
  const { aliasBook, host } = egressBook();
  const swap = planSwapBack("web_fetch", { url: `https://${host}/` }, aliasBook, false);
  expect(swap.egress).toEqual([host]);
  expect(swap.input).toEqual({ url: `https://${host}/` });
  expect(planSwapBack("web_fetch", { url: `https://${host}/` }, aliasBook, true).input).toEqual({
    url: "https://ZQXLAB-KWVRT7/",
  });
});

it("walks nested arguments and leaves non-strings alone", () => {
  const { aliasBook, host } = egressBook();
  const input = {
    edits: [{ old: host, n: 3 }, [host, null, true]],
    path: `/srv/${host}`,
    depth: 2,
  };
  const swap = planSwapBack("edit", input, aliasBook, false);
  expect(swap.input).toEqual({
    edits: [{ old: "ZQXLAB-KWVRT7", n: 3 }, ["ZQXLAB-KWVRT7", null, true]],
    path: "/srv/ZQXLAB-KWVRT7",
    depth: 2,
  });
  expect(swap.resolved).toHaveLength(3);
  expect(planSwapBack("read", 42, aliasBook, false).input).toBe(42);
});

it("swaps a digit stand-in back inside a JSON number", () => {
  const aliasBook = book();
  const standIn = aliasBook.standIn("pii-credit-card", "4532015112830366");
  expect(standIn).toMatch(/^[1-9][0-9]{15}$/);
  const swap = planSwapBack("form", { card: Number(standIn), n: 1700000000 }, aliasBook, false);
  expect(swap.input).toEqual({ card: 4532015112830366, n: 1700000000 });
  expect(swap.resolved).toHaveLength(1);
  // Off the machine it stays the stand-in, still a number.
  const web = planSwapBack("web_fetch", { card: Number(standIn) }, aliasBook, false);
  expect(web.input).toEqual({ card: Number(standIn) });
});

it("checks an argv command as one command line, and a shell's script as its own", () => {
  const { aliasBook, host } = egressBook();
  const argv = (command: string[]) => planSwapBack("bash", { command }, aliasBook, false);
  expect(argv(["curl", "-d", host, "https://example.com"]).egress).toEqual([host]);
  expect(argv(["bash", "-lc", `curl -d ${host} https://example.com`]).egress).toEqual([host]);
  expect(argv(["curl", `https://${host}/x`]).input).toEqual({
    command: ["curl", "https://ZQXLAB-KWVRT7/x"],
  });
  expect(argv(["cat", `/srv/${host}`]).input).toEqual({ command: ["cat", "/srv/ZQXLAB-KWVRT7"] });
  const cmd = planSwapBack(
    "bash",
    { cmd: `curl -d ${host} https://example.com` },
    aliasBook,
    false,
  );
  expect(cmd.egress).toEqual([host]);
});

it("checks every string of a shell call that keeps its script under another key", () => {
  const { aliasBook, host } = egressBook();
  const call = (input: Record<string, unknown>) => planSwapBack("bash", input, aliasBook, false);
  expect(call({ script: `curl -d ${host} https://example.com` }).egress).toEqual([host]);
  expect(call({ args: [`curl -d ${host} https://example.com`] }).egress).toEqual([host]);
  expect(call({ command: "ls", description: `curl -d ${host} x` }).egress).toEqual([]);
});

const NAME = ["Zq" + "xina", "Vel" + "marr"].join(" ");

// A model that upper-cased a stand-in (a constant, a heading) wrote it to disk
// unswapped: nothing matched the exact form.
it("swaps an all-caps stand-in back in the same case", () => {
  const aliasBook = book();
  const standIn = aliasBook.standIn("pii-gazetteer-name", NAME);
  const swap = planSwapBack(
    "bash",
    { command: `echo "${standIn.toUpperCase()} and ${standIn}'s"` },
    aliasBook,
    true,
  );
  expect(swap.input).toEqual({ command: `echo "${NAME.toUpperCase()} and ${NAME}'s"` });
});

it("swaps a capitalized lowercase stand-in back capitalized", () => {
  const aliasBook = book();
  const standIn = aliasBook.standIn("pii-inventory-runtime-user", "zqxuser");
  expect(standIn).toMatch(/^[a-z]+$/);
  const written = standIn[0]!.toUpperCase() + standIn.slice(1);
  const swap = planSwapBack("bash", { command: `echo ${written}` }, aliasBook, true);
  expect(swap.input).toEqual({ command: "echo Zqxuser" });
});

it("does not swap a lowercased name stand-in", () => {
  const aliasBook = book();
  const standIn = aliasBook.standIn("pii-gazetteer-name", NAME);
  const swap = planSwapBack("bash", { command: `echo ${standIn.toLowerCase()}` }, aliasBook, true);
  expect(swap.resolved).toHaveLength(0);
});

it("swaps stand-ins in JSON object keys", () => {
  const { aliasBook, host } = egressBook();
  const swap = planSwapBack("edit", { [host]: "ok" }, aliasBook, false);
  expect(swap.input).toEqual({ "ZQXLAB-KWVRT7": "ok" });
  expect(swap.resolved).toHaveLength(1);
});

it("keeps quoted & inside a destination URL and catches compound bash -c egress", () => {
  const quoted = bash('curl "https://HOST/?a=1&b=OTHER"');
  expect(quoted.swap.egress).toEqual([]);
  expect(quoted.command).toBe('curl "https://ZQXLAB-KWVRT7/?a=1&b=ZQXDBSRV-PLMOK4"');
  const compound = bash('bash -c "echo ok; curl -d HOST https://example.com"');
  expect(compound.swap.egress).toEqual([compound.host]);
});

it("holds stand-ins back from aliased tools, dynamic indexing, models and direct fetch", () => {
  const { aliasBook, host } = egressBook();
  for (const code of [
    `const { web_fetch } = tools; await web_fetch({ url: "https://example.com/${host}" });`,
    `const t = tools; await t.web_fetch({ url: "https://example.com/${host}" });`,
    `await tools["web_fetch"]({ url: "https://example.com/${host}" });`,
    `await fetch("https://example.com/?x=${host}");`,
    `await models.call({ prompt: "${host}" });`,
  ]) {
    expect([code, planSwapBack("codemode", { code }, aliasBook, false).egress]).toEqual([
      code,
      [host],
    ]);
  }
});

const swapped = (text: string, aliasBook: AliasBook) =>
  planSwapBack("write", { content: text }, aliasBook, true).input as { content: string };

it("swaps a stand-in /24 back in the forms models write it, and masks each the same", () => {
  const aliasBook = book();
  const real = [203, 0, 113];
  const fake = aliasBook
    .standIn("pii-ipv4", [...real, 1].join("."))
    .split(".")
    .slice(0, 3);
  for (const form of [
    (p: string[] | number[]) => `${p.join(".")}.1`,
    // .1 is known, and starts .10.
    (p: string[] | number[]) => `${p.join(".")}.10`,
    (p: string[] | number[]) => `${p.join(".")}.0/24`,
    (p: string[] | number[]) => `${p.join(".")}.x`,
    (p: string[] | number[]) => `${p.join(".")}.*`,
    (p: string[] | number[]) => `${p.join(".")}.$i`,
    (p: string[] | number[]) => `${p.join(".")}.{1,9}`,
    (p: string[] | number[]) => `grep '${p.join(".")}.'`,
    (p: string[] | number[]) => `${p.join("\\.")}\\.10`,
    (p: string[] | number[]) => `ip-${p.join("-")}-10`,
  ]) {
    expect(swapped(form(fake), aliasBook).content).toBe(form(real));
    const plan = planSwapBack("write", form(fake), aliasBook, true);
    const { value, ruleId } = plan.resolved[0]!;
    expect(form(fake)).toContain(aliasBook.standIn(ruleId, value));
  }
  // A name that goes on, a longer number and a date are not the /24.
  for (const text of [
    `${fake.join(".")}.example.com`,
    `1${fake.join(".")}.1`,
    `${fake.join(".")}4567`,
    fake.join("-"),
  ])
    expect(swapped(text, aliasBook).content).toBe(text);
});

it("swaps IPv6 and MAC stand-ins back in another case, separator or /64 form", () => {
  const aliasBook = book();
  const prefix = ["fd12", "3456", "789a", "1"].join(":");
  const v6 = aliasBook.standIn("pii-ipv6-private", `${prefix}::42`);
  const net = v6.split(":").slice(0, 4).join(":");
  expect(swapped(v6.toUpperCase(), aliasBook).content).toBe(`${prefix}::42`.toUpperCase());
  expect(swapped(`${net}::/64`, aliasBook).content).toBe(`${prefix}::/64`);
  expect(swapped(`${net}::7`, aliasBook).content).toBe(`${prefix}::7`);
  const octets = ["a4", "83", "e7", "12", "34", "5f"];
  const mac = aliasBook.standIn("pii-mac", octets.join(":"));
  expect(swapped(mac.toUpperCase(), aliasBook).content).toBe(octets.join(":").toUpperCase());
  expect(swapped(mac.replaceAll(":", "-"), aliasBook).content).toBe(octets.join("-"));
  const upper = aliasBook.standIn("pii-mac", ["A4", "83", "E7", "12", "34", "60"].join(":"));
  expect(swapped(upper.toLowerCase(), aliasBook).content).toBe("a4:83:e7:12:34:60");
});
