import { describe, expect, it } from "bun:test";
import { redactText } from "../core.ts";
import {
  beginScanBudget,
  withScanBudget,
  compileRule,
  compileInventoryEntry,
  setRuntimeInventory,
  RULES,
  scan,
  scanWindows,
  SCAN_WINDOW_CHARS,
  assertScanBudget,
  currentScanBudgetMs,
  setScanBudgetMs,
  DEFAULT_SCAN_BUDGET_MS,
  ruleBudgetFloorMs,
} from "./rules.ts";

describe("per-rule budget floor", () => {
  it("grows with a raised scan budget so a slow host can stop tripping", () => {
    try {
      setScanBudgetMs(DEFAULT_SCAN_BUDGET_MS * 3);
      expect(ruleBudgetFloorMs()).toBe(1_500);
    } finally {
      setScanBudgetMs(null);
    }
  });

  it("never drops below 500ms when the budget is lowered", () => {
    try {
      expect(ruleBudgetFloorMs()).toBe(500);
      setScanBudgetMs(1_000);
      expect(ruleBudgetFloorMs()).toBe(500);
    } finally {
      setScanBudgetMs(null);
    }
  });
});

describe("upstream detector parity", () => {
  it("loads every detector block from the pinned upstream config", async () => {
    const config = (await Bun.file(`${import.meta.dir}/default-config.json`).json()) as {
      rules: Array<{ id: string }>;
    };
    const loadedIds = new Set(RULES.map((rule) => rule.id));

    expect(config.rules).toHaveLength(76);
    expect(config.rules.every((rule) => loadedIds.has(rule.id))).toBe(true);
  });
});

describe("personal inventory template", () => {
  it("ships inert rules that all compile", async () => {
    const config = (await Bun.file(`${import.meta.dir}/../user-config.example.json`).json()) as {
      rules: Array<{ id: string; category: string }>;
    };
    expect(config.rules.length).toBeGreaterThan(0);
    for (const rule of config.rules) {
      expect(rule.category).toBe("pii");
      expect(() => compileRule(rule as never)).not.toThrow();
    }
    // Inert: the example values match nothing a user would type.
    expect(scan("deploy tonight").some((f) => f.ruleId.startsWith("pii-personal-"))).toBe(false);
  });
});

describe("upstream PII parity", () => {
  it("detects Luhn-valid card numbers and rejects bad checksums", () => {
    const findings = scan("card 4532015112830366");
    expect(findings.some((f) => f.ruleId === "pii-credit-card")).toBe(true);
    expect(scan("card 4111111111111112").some((f) => f.ruleId === "pii-credit-card")).toBe(false);
  });

  it("exempts published gateway test numbers", () => {
    // Blocking on documentation fixtures trains users to disable the tool.
    expect(scan("card 4111111111111111").some((f) => f.ruleId === "pii-credit-card")).toBe(false);
  });

  it("detects compact international phone numbers, plus sign included", () => {
    const e164 = (text: string) =>
      scan(text)
        .filter((f) => f.ruleId === "pii-phone-e164")
        .map((f) => f.secretValue);
    expect(e164("call +15550149876 now")).toEqual(["+15550149876"]);
    expect(e164('{"phone":"+442079460958"}')).toEqual(["+442079460958"]);
    expect(e164("tel:+33142685300")).toEqual(["+33142685300"]);
    expect(e164("+498912345678")).toEqual(["+498912345678"]);
    // Not phone numbers: spaced arithmetic, too few or too many digits, a
    // plus inside a word or a number, a leading zero.
    for (const text of [
      "x + 100000000",
      "+1234567",
      "+1234567890123456",
      "1e+10000000",
      "a++15550149876",
      "+05550149876",
    ])
      expect(e164(text)).toEqual([]);
  });
});

describe("generic secret detection", () => {
  const found = (text: string, id: string) =>
    scan(text)
      .filter((f) => f.ruleId === id)
      .map((f) => f.secretValue);

  it("detects a password told in a sentence, not the prose after the word", () => {
    const secret = ["Tr0ub4dor", "3xyz"].join("&");
    expect(found(`my password is ${secret} for the site`, "password-prose")).toEqual([secret]);
    expect(found(`set the password to '${secret}'.`, "password-prose")).toEqual([secret]);
    for (const prose of [
      "the password is required.",
      "the password is incorrect, try again",
      "password is stored in the vault",
    ])
      expect(found(prose, "password-prose")).toEqual([]);
  });

  it("detects a secret given as a flag's value, not a placeholder or a path", () => {
    const secret = ["Tr0ub4dor", "3xyz"].join("");
    expect(found(`tool --password ${secret} run`, "cli-secret-flag")).toEqual([secret]);
    expect(found(`tool --db-password ${secret}`, "cli-secret-flag")).toEqual([secret]);
    expect(found(`curl --api-key '${secret}' url`, "cli-secret-flag")).toEqual([secret]);
    for (const not of [
      "tool --password PASSWORD",
      "tool --token <your-token>",
      "tool --token $GITHUB_TOKEN",
      "tool --password --verbose",
      "tool --password-file /etc/app/secret.txt",
      "tool --secret ./secrets/prod.json",
    ])
      expect(found(not, "cli-secret-flag")).toEqual([]);
  });

  it("takes a label holding ip, or a host or server, as context for a public address", () => {
    const address = [81, 2, 69, 142].join(".");
    for (const text of [`host ${address} up`, `server_ip=${address}`, `ssh deploy@${address}`])
      expect(found(text, "pii-ipv4-public")).toEqual([address]);
    for (const not of [
      `bumped to ${address} today`,
      "server 120.0.6099.109 released",
      "host 127.0.0.1 up",
    ])
      expect(found(not, "pii-ipv4-public")).toEqual([]);
  });

  it("detects values behind quoted JSON keys", () => {
    const value = "0123456789abcdef".repeat(3).slice(0, 40);
    const findings = scan(JSON.stringify({ apiKey: value }));

    expect(findings.some((f) => f.ruleId === "generic-secret")).toBe(true);
    expect(findings[0]).toMatchObject({
      ruleId: "generic-secret",
      secretValue: value,
    });
  });

  it("detects LiteLLM master keys", () => {
    const value = "8d941fe70c2a6b35e481f09d72ac463fe905b178";
    const findings = scan(`master_key: "${value}"`);

    expect(findings.some((f) => f.ruleId === "generic-secret")).toBe(true);
    expect(findings[0]).toMatchObject({
      ruleId: "generic-secret",
      secretValue: value,
    });
  });
});

describe("env-assignment in prose", () => {
  const found = (text: string) => scan(text).some((f) => f.ruleId === "env-assignment");

  it("reads a credential word in a sentence as a word", () => {
    // From a Go comment: the identifier went upstream as a password.
    expect(found("// stays servable. One pass = WhiskyJumpingFox feed through the same")).toBe(
      false,
    );
    expect(found("# each token = SessionCounter of the run")).toBe(false);
  });

  it("still finds a credential written the way credentials are", () => {
    for (const text of [
      "One pass = Xk9fQ2mZwr feed through",
      'One pass = "WhiskyJumpingFox" here',
      "export PASSWORD=WhiskyJumpingFox",
      "password = WhiskyJumpingFox",
      "One PASS = WhiskyJumpingFox feed",
    ])
      expect(found(text)).toBe(true);
  });

  it("reads a variable on the right of an assignment in code as a variable", () => {
    // A tuple assignment read a parameter as a password, and its stand-in,
    // never swapped back, was written into the file.
    for (const text of [
      "        self.think_below, self.think_tokens = think_below, think_tokens",
      "self.max_tokens = max_new_tokens",
      "max_tokens = n_tokens_left, x",
      "api_token = settings_value",
    ])
      expect(found(text)).toBe(false);
  });

  it("still finds a snake_case value that is quoted or carries a digit or capital", () => {
    for (const text of [
      'api_token = "correct_horse_battery"',
      "api_token = hunter_two_7seven",
      "API_TOKEN=Correct_Horse_Battery",
    ])
      expect(found(text)).toBe(true);
  });
});

describe("local rule additions", () => {
  it("detects provider prefixes added locally and deduplicated in default config", () => {
    for (const [text, id] of [
      [`key: hf_${"aB3xK9mQ2wR7vT5zY8cN1jF4hL6pD0sGq1"}`, "huggingface-token"],
      [`signing: whsec_a1b2c3d4e5f6g7h8i9j0k1l2m3n4`, "stripe-secret-key"],
      [`Authorization: Bearer AbCdEf1234567890abcdefGHIJKL`, "bearer"],
      [
        "DefaultEndpointsProtocol=https;AccountKey=" +
          "q2Zw8xR5tY3uI9oP1aS6dF7gH0jK4lM9nbV2cX5zB8mQ3wE6rT1yU4iO0pL7kJ9hG+dz/==;",
        "azure-storage-key",
      ],
    ] as const) {
      const findings = scan(text);
      expect(findings.some((f) => f.ruleId === id)).toBe(true);
    }
  });

  it("anchors entropy to secret-labeled fields", () => {
    const value = "jK4p9vX2mQ8wZ5rT3yB6nC1dF7gH0aS";
    const findings = scan(`client_secret: "${value}"`);
    expect(findings.some((f) => f.ruleId === "anchored-entropy")).toBe(true);
  });

  it("skips hex digests and lowercase words under the entropy rule", () => {
    // 40 hex chars under a secret-ish key: almost always a digest, not a key.
    expect(
      scan(`client_secret: "${"a3f9c1d7e2b8405f".repeat(2)}"`).some(
        (f) => f.ruleId === "anchored-entropy",
      ),
    ).toBe(false);
    // All-lowercase alphabet passes the entropy gate but fails the class check.
    expect(
      scan(`vault_token: "abcdefghijklmnopqrstuvwxyz"`).some(
        (f) => f.ruleId === "anchored-entropy",
      ),
    ).toBe(false);
  });

  it("does not treat ordinary code identifiers as secret fields", () => {
    for (const text of [
      "whichKeyWritable = pkgs.stdenv.hostPlatform.system;",
      "whichKeyMenu = pkgs.writeShellApplication;",
    ]) {
      expect(scan(text).some((f) => f.ruleId === "anchored-entropy")).toBe(false);
    }
  });

  it("synthesizes structural hostnames and usernames without hardcoded fleet literals", () => {
    for (const [text, id, secretValue] of [
      ["path /home/operator/nix-dotfiles", "pii-home-user", "operator"],
      ["path /home/newhire/docs", "pii-home-user", "newhire"],
      ["camera at adalina-room.lan:7447", "pii-internal-host", "adalina-room.lan"],
      ["peer 100.96.26.43 up", "pii-tailscale-ip", "100.96.26.43"],
      ["ssh deploy@buildbox", "pii-user-at-host", "deploy"],
      ['owner = "docs-team"', "pii-labeled-user", "docs-team"],
    ] as const) {
      const findings = scan(text);
      expect(findings.some((f) => f.ruleId === id)).toBe(true);
      expect(findings.some((f) => f.ruleId === id && f.secretValue === secretValue)).toBe(true);
    }
    // No hardcoded personal fleet literals ship in the built-in rules.
    for (const text of ["Inkling 2 Mini is out", "mini pc review", "they rob banks"]) {
      expect(scan(text).filter((f) => f.category === "pii")).toEqual([]);
    }
  });

  it("does not fire generic PII on public or non-identity text", () => {
    expect(
      scan("see github.com/nixos for docs").some((f) => f.ruleId === "pii-internal-host"),
    ).toBe(false);
    expect(scan("localhost is always local").some((f) => f.ruleId === "pii-internal-host")).toBe(
      false,
    );
    expect(scan("dns 8.8.8.8 without context").some((f) => f.ruleId === "pii-tailscale-ip")).toBe(
      false,
    );
    expect(scan("price @ 5 is not an address").some((f) => f.ruleId === "pii-user-at-host")).toBe(
      false,
    );
    expect(scan("login = true").some((f) => f.ruleId === "pii-labeled-user")).toBe(false);
    expect(scan('user = "Display Name"').some((f) => f.ruleId === "pii-labeled-user")).toBe(false);
  });

  it("leaves documented CIDR ranges alone", () => {
    const range = `${[100, 64, 0, 0].join(".")}/10`;
    expect(
      scan(`// CGN ${range} is carrier-grade NAT`).some((f) => f.ruleId === "pii-tailscale-ip"),
    ).toBe(false);
    expect(
      scan(`peer ${[100, 101, 2, 3].join(".")} up`).some((f) => f.ruleId === "pii-tailscale-ip"),
    ).toBe(true);
  });

  it("synthesizes single-label hostnames in labeled assignments", () => {
    for (const [text, secretValue] of [
      ['hostname = "backupbox"', "backupbox"],
      ['machine = "builder-01"', "builder-01"],
      ["server=prod-02", "prod-02"],
    ] as const) {
      const findings = scan(text);
      expect(findings.some((f) => f.ruleId === "pii-labeled-host")).toBe(true);
      expect(
        findings.some((f) => f.ruleId === "pii-labeled-host" && f.secretValue === secretValue),
      ).toBe(true);
    }
  });

  it("does not fire labeled-host on public or placeholder names", () => {
    for (const text of [
      "HostName github.com",
      'host = "localhost"',
      'hostname = "server"',
      "8GB host: don't let one flake fetch pin the cache",
      "niriConfigs = lib.mapAttrsToList (host: u: {",
      "const host = normalizeHostname(identity.hostname);",
      "machine = readMachineName()",
      "// names a via host: the endpoint suffix on",
      "the server: one process per port",
      "const server = app;",
      "Server: python3 -m http.server 8000",
      'host: python3 -c "print(1)"',
      "server = node --watch index.js",
    ]) {
      expect(scan(text).some((f) => f.ruleId === "pii-labeled-host")).toBe(false);
    }
  });

  it("takes a labeled host that is followed by the next key", () => {
    const findings = scan("host=prod-02 user=app");
    expect(
      findings.some((f) => f.ruleId === "pii-labeled-host" && f.secretValue === "prod-02"),
    ).toBe(true);
  });

  it("does not take a code expression for a labeled username", () => {
    for (const text of [
      'const user = msg.role === "user";',
      "const owner = this.unalias(x);",
      "this.login = pick;",
      "user = a ?? b",
      "if (login == other) {",
      "user = rows[0]",
    ]) {
      expect(scan(text).some((f) => f.ruleId === "pii-labeled-user")).toBe(false);
    }
    // A quoted value is a literal, in code or not.
    expect(scan('const user = "zqxops";').some((f) => f.ruleId === "pii-labeled-user")).toBe(true);
  });

  it("does not take a number for a username or a host", () => {
    for (const text of [
      "owner: 1000",
      "user=501",
      "login: 4242",
      '"user": "161"',
      "server: 8080",
      "machine: 12",
      "host: 10",
    ]) {
      expect(
        scan(text).some((f) => f.ruleId === "pii-labeled-host" || f.ruleId === "pii-labeled-user"),
      ).toBe(false);
    }
    // A digit in a name is still a name.
    expect(scan("user: ops42").some((f) => f.ruleId === "pii-labeled-user")).toBe(true);
    expect(scan("host: web01").some((f) => f.ruleId === "pii-labeled-host")).toBe(true);
  });

  it("does not take type annotations for hosts or usernames", () => {
    for (const text of [
      "let host: string;",
      "{ user: string; server: number }",
      "def f(host: str, user: int):",
      "hostname: Option<String>",
      "server: Array<Host>",
    ]) {
      expect(
        scan(text).some((f) => f.ruleId === "pii-labeled-host" || f.ruleId === "pii-labeled-user"),
      ).toBe(false);
    }
  });

  it("does not mistake self, hm and method calls for internal hostnames", () => {
    const hit = (text: string) => scan(text).some((f) => f.ruleId === "pii-internal-host");
    for (const root of ["self", "hm", "this", "super", "cls", "osConfig", "inputs.self", "b"])
      for (const suffix of ["home", "local", "internal"])
        expect(hit(`x = ${root}.${suffix};`)).toBe(false);
    expect(hit("book.home(value)")).toBe(false);
    for (const host of ["hm.lan", "zqxbox.home", "web.self.internal", "zqxbox.lan(up)"])
      expect(hit(`ping ${host}`)).toBe(true);
  });

  it("does not mistake Nix attribute paths for internal hostnames", () => {
    for (const text of [
      "u.xdg.configFile",
      "home-manager.users.rstocchi.home",
      "options.local",
      "file = ./.env.local",
      "edit .claude/settings.local.json",
      "see config.home.yaml",
    ]) {
      expect(scan(text).some((f) => f.ruleId === "pii-internal-host")).toBe(false);
    }
    const findings = scan("stream at adalina-room.lan:7447, mesh ai.corp");
    expect(findings.some((f) => f.ruleId === "pii-internal-host")).toBe(true);
  });

  it("does not mistake version pins for user@host addresses", () => {
    for (const text of ["depends on repo@v1", "pin lib bar@1.0.0"]) {
      expect(scan(text).some((f) => f.ruleId === "pii-user-at-host")).toBe(false);
    }
  });

  it("does not mistake a symbol at a hex address for user@host", () => {
    for (const text of ["loads lookup@0x836a824[chunkIdx]", "read mode@0X0803DEAE here"]) {
      expect(scan(text).some((f) => f.ruleId === "pii-user-at-host")).toBe(false);
    }
    expect(scan("ssh zqxops@0xbox").some((f) => f.ruleId === "pii-user-at-host")).toBe(true);
  });

  it("detects device identity and network credentials", () => {
    for (const [text, id, secretValue] of [
      ["dev AA:BB:CC:DD:EE:FF up", "pii-mac", "AA:BB:CC:DD:EE:FF"],
      [
        'machine-id = "a1b2c3d4e5f60718293a4b5c6d7e8f90"',
        "pii-machine-id",
        "a1b2c3d4e5f60718293a4b5c6d7e8f90",
      ],
      ['networking.hostId = "deadbeef"', "pii-machine-id", "deadbeef"],
      ['ssid = "HomeNet"', "pii-ssid", "HomeNet"],
      [
        "key otpauth://totp/svc?secret=JBSWY3DPEHPK3PXP",
        "totp-uri",
        "otpauth://totp/svc?secret=JBSWY3DPEHPK3PXP",
      ],
      ["Authorization: Basic dXNlcjpwYXNz", "basic-auth-header", "dXNlcjpwYXNz"],
      ["curl -u admin:s3cret https://x", "curl-basic-auth", "admin:s3cret"],
      ['psk = "sup3rsecretwifi"', "wifi-psk", "sup3rsecretwifi"],
    ] as const) {
      const findings = scan(text);
      expect(findings.some((f) => f.ruleId === id)).toBe(true);
      expect(findings.some((f) => f.ruleId === id && f.secretValue === secretValue)).toBe(true);
    }
  });

  it("reads a Basic login in JSON and code, and one a registry keeps", () => {
    const login = Buffer.from("deploy:Hq7vTz2Lw9").toString("base64");
    for (const [text, id] of [
      [`{"Authorization": "Basic ${login}"}`, "basic-auth-header"],
      [`{'Authorization': 'Basic ${login}'}`, "basic-auth-header"],
      [`"{\\"Authorization\\": \\"Basic ${login}\\"}"`, "basic-auth-header"],
      [`headers.set("Authorization", "Basic ${login}")`, "basic-auth-header"],
      [`{"auths": {"r.example": {"auth": "${login}"}}}`, "encoded-login"],
      [`//r.example/:_auth=${login}`, "encoded-login"],
    ] as const)
      expect([text, scan(text).find((f) => f.ruleId === id)?.secretValue]).toEqual([text, login]);
    for (const text of ['{"auth": "required"}', '{"auth": "c2Vzc2lvbg=="}', "_auth = disabled"])
      expect([text, scan(text).some((f) => f.ruleId === "encoded-login")]).toEqual([text, false]);
  });

  it("reads a browser session's Slack pair and a phone number without its space", () => {
    const cookie = `xoxd-${"aB3%2Fd".repeat(8)}%3D`;
    const token = `xoxc-${"1234567890-".repeat(3)}${"a1b2c3d4".repeat(8)}`;
    for (const value of [cookie, token])
      expect(scan(`d=${value};`).find((f) => f.ruleId === "slack-token")?.secretValue).toBe(value);
    const phone = (text: string) => scan(text).some((f) => f.ruleId === "pii-phone-us");
    for (const text of ["call (415)867-5309", "call (415) 867-5309", "call 415-867-5309"])
      expect([text, phone(text)]).toEqual([text, true]);
    expect(phone("range 415867-5309")).toBe(false);
  });

  it("leaves a labelled fingerprint whole, and masks a longer run without one", () => {
    const run = (octets: number) =>
      Array.from({ length: octets }, (_, at) =>
        ((at * 37 + 11) % 256).toString(16).padStart(2, "0"),
      )
        .join(":")
        .toUpperCase();
    const macs = (text: string) => scan(text).filter((f) => f.ruleId === "pii-mac").length;
    for (const text of [
      `sha256 Fingerprint=${run(32)}`,
      `SHA1 Fingerprint=${run(20)}`,
      `\t SHA256: ${run(32)}`,
      `MD5:${run(16)}`,
    ])
      expect([text, macs(text)]).toEqual([text, 0]);
    expect(macs(`key ${run(32)}`)).toBe(5);
    expect(macs(`client-id 01:${run(6)}`)).toBe(1);
  });

  it("does not fire device rules on lookalikes", () => {
    for (const [text, id] of [
      ["uuid 123e4567-e89b-12d3-a456-426614174000", "pii-mac"],
      ['version = "1a2b3c4d"', "pii-machine-id"],
      ["mysql -u root db", "curl-basic-auth"],
      ['curl -u "$USER:$PASS" https://x', "curl-basic-auth"],
      ['psk = "x"', "wifi-psk"],
    ] as const) {
      expect(scan(text).some((f) => f.ruleId === id)).toBe(false);
    }
  });

  it("detects bare high-entropy tokens on their own line", () => {
    const token = "K7mQ2vX9pL4sW8eR1tY6uI3oP5aS0dF9gH2jK6";
    const findings = scan(`key is\n${token}\ndeployed`);
    expect(findings.some((f) => f.ruleId === "lone-token-line")).toBe(true);
    expect(findings.some((f) => f.ruleId === "lone-token-line" && f.secretValue === token)).toBe(
      true,
    );
  });

  it("does not fire lone-token on digests, ids, keys, or prose", () => {
    for (const text of [
      "a3f9c1d7e2b8405fa3f9c1d7e2b8405f",
      "123e4567-e89b-12d3-a456-426614174000",
      "zp1x80dxy3sisrxg5a76pa65np98fhss",
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBn0SNDbMs8czytggZLhjLEmjoSSYNV6CUeWphzDU",
      "supercalifragilisticexpialidocious",
      "short-value",
      "d=/tmp/claude-1000/-home-user-dotfiles/33780a2f-db9c-4b12-b402-184c4da19d45/scratchpad",
      "projects/-home-user-work/bb2ba9e9-8aa5-4991-a42a-d457272baa9b.jsonl",
      "extracted/lfn-media-backup-1794623145//",
      "4kqv0ry5sbh8zc1d2wz7n6x9gj3fmiap-hello-2.12.1",
      `sha256-${Buffer.from("0f1e2d3c4b5a69788796a5b4c3d2e1f0").toString("base64")}`,
    ]) {
      expect(scan(text).some((f) => f.ruleId === "lone-token-line")).toBe(false);
    }
  });

  it("does not treat SSH vendor-extension algorithms as emails or user@host", () => {
    const config =
      "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256@libssh.org\n" +
      "Ciphers chacha20-poly1305@openssh.com";
    expect(
      scan(config).some((f) => f.ruleId === "pii-email" || f.ruleId === "pii-user-at-host"),
    ).toBe(false);
  });

  it("detects bare public IPs but not versions or private ranges", () => {
    const findings = scan("8.8.8.8");
    expect(findings.some((f) => f.ruleId === "pii-ipv4-lone")).toBe(true);
    expect(findings.some((f) => f.ruleId === "pii-ipv4-lone" && f.secretValue === "8.8.8.8")).toBe(
      true,
    );
    for (const [text, id] of [
      ["192.168.1.10", "pii-ipv4-lone"],
      ["999.1.1.1", "pii-ipv4-lone"],
      ["2026.09.13.1", "pii-ipv4-lone"],
      ["v1.2.3.4", "pii-ipv4-lone"],
      ["1.2.3", "pii-ipv4-lone"],
    ] as const) {
      expect(scan(text).some((f) => f.ruleId === id)).toBe(false);
    }
    expect(scan("192.168.1.10").some((f) => f.ruleId === "pii-ipv4")).toBe(true);
  });

  it("detects checksum-valid wallet addresses, WIF keys, and valid IBANs", () => {
    const p2pkh = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
    const bech32 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    const bech32m = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
    const wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
    for (const [text, id, secretValue] of [
      [`pay ${p2pkh}`, "btc-address", p2pkh],
      [`pay ${bech32}`, "btc-address", bech32],
      [`pay ${bech32m}`, "btc-address", bech32m],
      [
        "to 0x1234567890abcdef1234567890abcdef12345678",
        "eth-address",
        "0x1234567890abcdef1234567890abcdef12345678",
      ],
      [`key ${wif}`, "wif-private-key", wif],
      ["iban DE89370400440532013000", "iban", "DE89370400440532013000"],
    ] as const) {
      const findings = scan(text);
      expect(findings.some((f) => f.ruleId === id)).toBe(true);
      expect(findings.some((f) => f.ruleId === id && f.secretValue === secretValue)).toBe(true);
    }
    // Bad-checksum lookalikes (e.g. Base58 identifiers) are rejected.
    expect(
      scan("pay 1A2B3C4D5E6F7G8H9J2K3M4N5P6Q7R8").some((f) => f.ruleId === "btc-address"),
    ).toBe(false);
    expect(scan(`key 5${"J".repeat(50)}`).some((f) => f.ruleId === "wif-private-key")).toBe(false);
    expect(scan("iban DE00123456789012345678").some((f) => f.ruleId === "iban")).toBe(false);
    // In the groups of four it is printed in, without the word after it.
    for (const [text, secretValue] of [
      ["IBAN GB82 WEST 1234 5698 7654 32", "GB82 WEST 1234 5698 7654 32"],
      ["pay DE89 3704 0044 0532 0130 00 EUR now", "DE89 3704 0044 0532 0130 00"],
    ] as const)
      expect(
        scan(text)
          .filter((f) => f.ruleId === "iban")
          .map((f) => f.secretValue),
      ).toEqual([secretValue]);
    expect(scan("AB12 THIS IS NOT ONE").some((f) => f.ruleId === "iban")).toBe(false);
    expect(scan("0x1234").some((f) => f.ruleId === "eth-address")).toBe(false);
  });

  it("detects context-gated US bank and passport numbers", () => {
    for (const [text, id, secretValue] of [
      ["routing 021000021 account 12345678", "pii-us-bank-account", "12345678"],
      ["passport 123456789", "pii-us-passport", "123456789"],
    ] as const) {
      const findings = scan(text);
      expect(findings.some((f) => f.ruleId === id)).toBe(true);
      expect(findings.some((f) => f.ruleId === id && f.secretValue === secretValue)).toBe(true);
    }
    for (const [text, id] of [
      ["order 12345678 shipped", "pii-us-bank-account"],
      ["call 123456789 now", "pii-us-passport"],
    ] as const) {
      expect(scan(text).some((f) => f.ruleId === id)).toBe(false);
    }
  });

  it("detects bank plain", () => {
    const findings = scan("acct 8158123456789012");
    expect(findings.some((f) => f.ruleId === "pii-bank-account-prefix")).toBe(true);
    expect(
      findings.some(
        (f) => f.ruleId === "pii-bank-account-prefix" && f.secretValue === "8158123456789012",
      ),
    ).toBe(true);
  });
  it("detects bank grouped", () => {
    const findings = scan("acct 8158-1234-5678-9012");
    expect(findings.some((f) => f.ruleId === "pii-bank-account-prefix")).toBe(true);
    expect(
      findings.some(
        (f) => f.ruleId === "pii-bank-account-prefix" && f.secretValue === "8158-1234-5678-9012",
      ),
    ).toBe(true);
  });
  it("detects customer export shapes", () => {
    const mac = "2600FC" + "90700DEC";
    expect(scan(`modem ${mac} online`).some((f) => f.ruleId === "pii-customer-mac")).toBe(true);
    expect(
      scan("contact JOHN.CFFERING at EXAMPLE dot COM").some(
        (f) => f.ruleId === "pii-customer-email",
      ),
    ).toBe(false);
    const email = "JOHN" + ".CFFERING" + "@" + "EXAMPLE" + ".COM";
    expect(scan(`mail ${email} sent`).some((f) => f.ruleId === "pii-customer-email")).toBe(true);
    expect(scan("name DOE,JOHN Q here").some((f) => f.ruleId === "pii-customer-name")).toBe(true);
    for (const text of ["row ZQXOAKES,MARY done", "row O'ZQXNEIL-PARK,ANNA J done"])
      expect(scan(text).some((f) => f.ruleId === "pii-customer-name")).toBe(true);
    expect(scan("home_phone: 5550149876 ok").some((f) => f.ruleId === "pii-customer-phone")).toBe(
      true,
    );
    expect(scan("customer_id 1000000000000 done").some((f) => f.ruleId === "pii-customer-id")).toBe(
      true,
    );
    expect(scan("wo_nbr 10000000000000 done").some((f) => f.ruleId === "pii-customer-wo")).toBe(
      true,
    );
  });

  it("rejects customer-rule lookalikes", () => {
    for (const text of ["ID", "FAIL", "C", "a1b2c3d4e5f", "012345678901"]) {
      expect(scan(`status ${text} ok`).some((f) => f.ruleId === "pii-customer-mac")).toBe(false);
    }
    expect(scan("Smith, John here").some((f) => f.ruleId === "pii-customer-name")).toBe(false);
    expect(scan("NULL, NULL here").some((f) => f.ruleId === "pii-customer-name")).toBe(false);
    // Uppercase lists in code: the part after the comma is not a first name.
    for (const text of [
      "nmcli -t -f NAME,TYPE connection show",
      'run("nmcli", ["-f", "IN-USE,SSID"])',
      "SELECT ID,EMAIL FROM users",
      "methods GET,POST allowed",
      "KEY,VALUE pairs",
    ])
      expect(scan(text).some((f) => f.ruleId === "pii-customer-name")).toBe(false);
    expect(scan("ticket 5550149876 closed").some((f) => f.ruleId === "pii-customer-phone")).toBe(
      false,
    );
    expect(scan("total 1000000000000 units").some((f) => f.ruleId === "pii-customer-id")).toBe(
      false,
    );
    expect(scan("count 10000000000000 rows").some((f) => f.ruleId === "pii-customer-wo")).toBe(
      false,
    );
  });

  it("detects 11070 identifiers plain and grouped", () => {
    const plain = "1107046800026";
    const plainFindings = scan(`ref ${plain} done`);
    expect(
      plainFindings.some((f) => f.ruleId === "pii-11070-identifier" && f.secretValue === plain),
    ).toBe(true);
    const grouped = "11070 4680 0026";
    const groupedFindings = scan(`ref ${grouped} done`);
    expect(
      groupedFindings.some((f) => f.ruleId === "pii-11070-identifier" && f.secretValue === grouped),
    ).toBe(true);
  });
  it("rejects short 11070 lookalikes", () => {
    for (const text of ["version 11070 track", "id 11070123", "call 11070 now"]) {
      expect(scan(text).some((f) => f.ruleId === "pii-11070-identifier")).toBe(false);
    }
  });
  it("detects labeled name", () => {
    const findings = scan("Name: Jane Exampleperson");
    expect(findings.some((f) => f.ruleId === "pii-labeled-name")).toBe(true);
    expect(
      findings.some(
        (f) => f.ruleId === "pii-labeled-name" && f.secretValue === "Jane Exampleperson",
      ),
    ).toBe(true);
  });
  it("detects patient name", () => {
    const findings = scan("patient: Ann Lee");
    expect(findings.some((f) => f.ruleId === "pii-labeled-name")).toBe(true);
    expect(
      findings.some((f) => f.ruleId === "pii-labeled-name" && f.secretValue === "Ann Lee"),
    ).toBe(true);
  });
  it("detects street address", () => {
    const findings = scan("ship to 123 Main St");
    expect(findings.some((f) => f.ruleId === "pii-street-address")).toBe(true);
    expect(
      findings.some((f) => f.ruleId === "pii-street-address" && f.secretValue === "123 Main St"),
    ).toBe(true);
  });
  it("detects avenue address", () => {
    const findings = scan("unit 5 Park Avenue");
    expect(findings.some((f) => f.ruleId === "pii-street-address")).toBe(true);
    expect(
      findings.some((f) => f.ruleId === "pii-street-address" && f.secretValue === "5 Park Avenue"),
    ).toBe(true);
  });

  it("detects coordinate pairs but not bare number pairs", () => {
    for (const text of ["meet at 40.7128, -74.0060", "40°42'46\"N 74°00'22\"W", "40°N, 74°W"]) {
      expect(
        scan(text).some((f) => f.ruleId === "pii-geo-decimal" || f.ruleId === "pii-geo-dms"),
      ).toBe(true);
    }
    for (const text of ["options 1, 2, 3", "call 5, 6", "v1.2, 3.4", "200, 300"]) {
      expect(
        scan(text).some((f) => f.ruleId === "pii-geo-decimal" || f.ruleId === "pii-geo-dms"),
      ).toBe(false);
    }
  });

  it("rejects prose lookalikes for inventory rules", () => {
    for (const [text, id] of [
      [" Lake House retreat", "pii-labeled-name"],
      ["username = ordinary_handle", "pii-labeled-name"],
      ["took 2 Road trips", "pii-street-address"],
      ["version 8159 track", "pii-bank-account-prefix"],
      // YAML frontmatter slugs. The rule's "i" flag also makes the value
      // pattern case-insensitive, so these matched on their second word.
      ["name: design-discipline", "pii-labeled-name"],
      ["name: ste-writing", "pii-labeled-name"],
      ["name: resolving-merge-conflicts", "pii-labeled-name"],
    ] as const) {
      expect(scan(text).some((f) => f.ruleId === id)).toBe(false);
    }
  });

  it("still catches capitalized names behind identity labels", () => {
    expect(scan("name: Tessa Marsh").some((f) => f.ruleId === "pii-labeled-name")).toBe(true);
  });

  it("detects Tailscale keys and age secret keys", () => {
    const ageKey = `AGE-SECRET-KEY-1${"qpzry9x8gf2tvdw0s3jn54khce6mua7l".repeat(2).slice(0, 58)}`;
    for (const [text, id] of [
      [`auth: tskey-auth-${"aB3xK9mQ2wR7vT5zY8cN1jF4hL6pD0sGqW"}`, "tailscale-key"],
      [`token: tskey-api-${"aB3xK9mQ2wR7vT5zY8cN1jF4hL6pD0sGqW"}`, "tailscale-key"],
      [`key = ${ageKey}`, "age-secret-key"],
    ] as const) {
      expect(scan(text).some((f) => f.ruleId === id)).toBe(true);
    }
  });

  it("masks a private IPv6 address with no context word, as private IPv4 is", () => {
    const fires = (text: string) => scan(text).some((f) => f.ruleId === "pii-ipv6-private");
    for (const text of ["peer fd12:3456:789a::7 up", "via fe80::1a2b%eth0", "fe80:0:0:0:1:2:3:4"])
      expect([text, fires(text)]).toEqual([text, true]);
    for (const text of ["link-local fe80::/10", "fd::read(x)", "let fdab = 1", "dead:fe80::1"])
      expect([text, fires(text)]).toEqual([text, false]);
  });
});

describe("bounded scanning", () => {
  it("matches unchunked results on normal texts", () => {
    for (const text of [
      "deploy to fixture.lan tonight",
      `api_key = "${"K7mQ2vX9pL4sW8eR1tY6uI3oP5aS0dF9gH2jK6"}" and host 10.1.2.3 up`,
      "nothing sensitive here, just prose about lunch",
      "contact bob@example.com about it",
    ]) {
      const plain = scan(text)
        .map((f) => `${f.ruleId}=${f.secretValue}`)
        .sort();
      const windowed = scanWindows(text);
      expect(windowed.trips).toEqual([]);
      expect(windowed.findings.map((f) => `${f.ruleId}=${f.secretValue}`).sort()).toEqual(plain);
    }
  });

  it("catches values straddling a window edge", () => {
    const secret = "10.2.3.4";
    const at = SCAN_WINDOW_CHARS - 4;
    const text = `${"x".repeat(at)} ${secret} ${"y".repeat(70_000 - at - secret.length - 2)}`;
    const { findings, trips } = scanWindows(text);
    expect(trips).toEqual([]);
    expect(findings.some((f) => f.secretValue === secret)).toBe(true);
  });

  it("omits the whole span when the budget is already spent", () => {
    beginScanBudget(0);
    try {
      const { findings, trips } = scanWindows("host 10.3.3.3 up");
      expect(findings).toEqual([]);
      expect(trips).toEqual([{ start: 0, end: 16 }]);
    } finally {
      beginScanBudget(null);
    }
  });
});

describe("scan budget configuration", () => {
  it("uses the configured envelope when a hook opens one", () => {
    const original = currentScanBudgetMs();
    setScanBudgetMs(1);
    try {
      beginScanBudget();
      const until = Date.now() + 10;
      while (Date.now() < until) {
        // Let the 1ms envelope expire. The 30s default would not throw here.
      }
      expect(() => assertScanBudget()).toThrow();
    } finally {
      beginScanBudget(null);
      setScanBudgetMs(null);
    }
    expect(currentScanBudgetMs()).toBe(original);
  });

  it("exports the default envelope", () => {
    expect(DEFAULT_SCAN_BUDGET_MS).toBeGreaterThanOrEqual(10_000);
  });
});

describe("freeform name recall", () => {
  it("catches unlabeled names starting with a gazetteer first name", () => {
    for (const [text, value] of [
      ["Marie Dubois called yesterday about the outage", "Marie Dubois"],
      ["Carlos Mendez filed the ticket", "Carlos Mendez"],
      ["met Louis St. Laurent at the venue", "Louis St. Laurent"],
      ["Mary McDonald signed off", "Mary McDonald"],
    ] as Array<[string, string]>) {
      const findings = scan(text);
      expect(
        findings.some((f) => f.ruleId === "pii-gazetteer-name" && f.secretValue === value),
      ).toBe(true);
    }
  });

  it("leaves non-name capitalized pairs alone", () => {
    for (const text of [
      "Lake House retreat next week",
      "White House briefing notes",
      "New York office relocation",
    ]) {
      expect(scan(text).filter((f) => f.category === "pii")).toEqual([]);
    }
  });

  it("leaves UI key names and chords alone", () => {
    for (const text of [
      "Press Tab to accept",
      "Press Ctrl+Tab to switch modes",
      "Press Enter to continue",
      "Press Escape for the palette",
    ]) {
      expect(scan(text).filter((f) => f.ruleId === "pii-gazetteer-name")).toEqual([]);
    }
  });

  it("masks no one- or two-letter personal value, whatever the rule", () => {
    const text = "user x logged in; see /home/ab/src and x@example.org";
    expect(redactText(text).text).toBe(text);
  });

  it("takes no one- or two-letter usernames", () => {
    for (const text of ["x@example.org", "ab@example.org", "/home/x/src", "/Users/ab/src"]) {
      expect(
        scan(text).filter((f) => f.ruleId === "pii-user-at-host" || f.ruleId === "pii-home-user"),
      ).toEqual([]);
    }
    expect(
      scan(["deploy", "@build", "box.io"].join("")).some((f) => f.ruleId === "pii-user-at-host"),
    ).toBe(true);
    expect(scan("/home/brantwell/src").some((f) => f.ruleId === "pii-home-user")).toBe(true);
  });

  it("takes the user from a Windows home path, in one backslash or two", () => {
    for (const text of [
      String.raw`C:\Users\brantwell\src`,
      String.raw`"cwd": "D:\\Users\\brantwell\\repo"`,
    ]) {
      const found = scan(text).filter((f) => f.ruleId === "pii-home-user");
      expect(found.map((f) => f.secretValue)).toEqual(["brantwell"]);
    }
    for (const text of [
      String.raw`C:\Users\Public\Desktop`,
      String.raw`C:\Users\Default\AppData`,
      String.raw`C:\Users\All Users\x`,
    ]) {
      expect(scan(text).some((f) => f.ruleId === "pii-home-user")).toBe(false);
    }
  });

  it("finds cloud account ids only where their context names them", () => {
    const uuid = "3f2b1c4d-9e8a-4b7c-a1d2-0e9f8a7b6c5d";
    for (const [text, id, value] of [
      ["arn:aws:iam::493817260154:role/deploy", "pii-aws-account", "493817260154"],
      ["arn:aws-us-gov:s3:::bucket", "pii-aws-account", null],
      ['"AccountId": "493817260154"', "pii-aws-account", "493817260154"],
      ["account_id = 493817260154", "pii-aws-account", "493817260154"],
      [`/subscriptions/${uuid}/resourceGroups/x`, "pii-azure-tenant", uuid],
      [`tenantId: ${uuid}`, "pii-azure-tenant", uuid],
      ["aws s3 cp s3://deploy-backups/db.gz .", "pii-s3-bucket", "deploy-backups"],
      ["https://deploy-logs.s3.us-east-1.amazonaws.com/x", "pii-s3-bucket-host", "deploy-logs"],
      ["https://deploy-logs.s3.amazonaws.com/x", "pii-s3-bucket-host", "deploy-logs"],
    ] as const) {
      const found = scan(text).filter((f) => f.ruleId === id);
      expect(found.map((f) => f.secretValue)).toEqual(value ? [value] : []);
    }
    for (const text of [
      "order 493817260154 shipped",
      `request ${uuid} failed`,
      "see docs.aws.amazon.com for s3",
    ]) {
      expect(scan(text).filter((f) => /aws|azure|s3/.test(f.ruleId))).toEqual([]);
    }
  });

  it("leaves commit subjects and file names alone", () => {
    for (const text of [
      "Add CLAUDE.md",
      "Add Search Tests",
      "Case Studies follow",
      "Else Branch removed",
      "Claude Code wrote this",
      "Mark README.md as stale",
      "Open Main.ts first",
    ]) {
      expect(scan(text).filter((f) => f.ruleId === "pii-gazetteer-name")).toEqual([]);
    }
    expect(scan("Mark Shelton.jr signed").some((f) => f.ruleId === "pii-gazetteer-name")).toBe(
      true,
    );
  });

  it("catches names behind titles without keeping the title", () => {
    const titled = scan("Please contact Dr. Elena Vasquez before noon");
    const hit = titled.find((f) => f.ruleId === "pii-titled-name");
    expect(hit?.secretValue).toBe("Elena Vasquez");
    expect(
      scan("Mr Smith will join").some(
        (f) => f.ruleId === "pii-titled-name" && f.secretValue === "Smith",
      ),
    ).toBe(true);
  });

  it("catches names behind sender-style labels", () => {
    expect(scan("From: James Okafor").some((f) => f.ruleId === "pii-labeled-name")).toBe(true);
    expect(scan("sender: Tom Becker").some((f) => f.ruleId === "pii-labeled-name")).toBe(true);
    expect(scan("To: Priya Ramanathan").some((f) => f.ruleId === "pii-labeled-name")).toBe(true);
  });

  it("documents dual-use residuals as limitations, not regressions", () => {
    // A dual-use name before an ordinary word is a phrase (COMMON_SECOND_WORDS);
    // before a word off that list it still fires, surname or not.
    expect(scan("Mark Done").some((f) => f.ruleId === "pii-gazetteer-name")).toBe(false);
    expect(scan("Grace Hopper retired").some((f) => f.ruleId === "pii-gazetteer-name")).toBe(true);
    expect(scan("Dr Pepper is in the fridge").some((f) => f.ruleId === "pii-titled-name")).toBe(
      true,
    );
  });
});

// A placeholder matched once is learned and then redacted everywhere, so the
// generic user/host rules must leave template words alone.
describe("placeholder words in user and host slots", () => {
  it("does not take template words for identities", () => {
    for (const text of [
      "ssh user@host host:path",
      "git clone git@github.com:owner/repo",
      "chown user:group file",
      "postgres://user:password@db.internal.example/app",
      "Blocked by user: recursive delete (rm -r)",
      'const user = await createUser({ name: "Alice" });',
      "rsync -a host: path",
    ]) {
      const hits = scan(text).filter((f) =>
        ["pii-user-at-host", "pii-labeled-user", "pii-labeled-host"].includes(f.ruleId),
      );
      expect(hits.map((f) => f.secretValue)).toEqual([]);
    }
  });

  it("still finds real names in the same slots", () => {
    expect(scan("ssh zqxops@buildbox").some((f) => f.ruleId === "pii-user-at-host")).toBe(true);
    expect(scan("user: zqxops\n").some((f) => f.ruleId === "pii-labeled-user")).toBe(true);
    expect(scan("hostname = zqxbuild").some((f) => f.ruleId === "pii-labeled-host")).toBe(true);
    // JSON-quoted forms and Unicode accented names.
    expect(scan('{"user": "zqxops"}').some((f) => f.ruleId === "pii-labeled-user")).toBe(true);
    expect(scan('{"hostname": "zqxbuild"}').some((f) => f.ruleId === "pii-labeled-host")).toBe(
      true,
    );
    expect(scan('{"sender": "José García"}').some((f) => f.ruleId === "pii-labeled-name")).toBe(
      true,
    );
  });

  it("detects expanded secret, PII, diff-prefixed PEM, and context-gated rules", () => {
    const snowflake = Buffer.from("123456789012345678").toString("base64url");
    const discord = `${snowflake}.GhIjKl.${"A".repeat(27)}`;
    const awsSess = `FwoGZXIvYXdzE${"A".repeat(100)}==`;
    const gcpRefresh = `1//0${"aB3dE5fG7h".repeat(5)}`;
    const sas = `https://acct.blob.core.windows.net/c?sv=2022-11-02&sig=${"A".repeat(40)}%2B%3D`;
    const tfc = `${"a1b2c3d4e5f6g7"}.atlasv1.${"X".repeat(64)}`;
    const op = `ops_eyJ${"A".repeat(100)}`;
    const bcrypt = "$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";
    const nsec = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5";
    const wg = `PrivateKey = ${"A".repeat(43)}=`;
    const diffPem = [
      "+-----BEGIN OPENSSH PRIVATE KEY-----",
      `+${"A".repeat(40)}`,
      "+-----END OPENSSH PRIVATE KEY-----",
    ].join("\n");
    const putty = [
      "PuTTY-User-Key-File-2: ssh-rsa",
      "Encryption: none",
      `Private-MAC: ${"a".repeat(40)}`,
    ].join("\n");
    for (const [text, id] of [
      [`token=${awsSess}`, "aws-session-token"],
      [`refresh=${gcpRefresh}`, "gcp-oauth-refresh"],
      [sas, "azure-sas-url"],
      [`bot ${discord}`, "discord-bot-token"],
      [`cfat_${"a1B2c3D4e5".repeat(4)}`, "cloudflare-token"],
      [tfc, "terraform-cloud-token"],
      [op, "onepassword-token"],
      [`key=phc_${"A1b2C3d4".repeat(5)}`, "modern-saas-tokens"],
      ["Authorization: Token a1b2c3d4e5f6g7h8i9j0", "auth-header-token"],
      [`X-Amz-Security-Token=${"A1b2C3d4".repeat(6)}`, "aws-sigv4"],
      [bcrypt, "password-hash"],
      [nsec, "nostr-nsec"],
      [wg, "wireguard-key"],
      [diffPem, "private-key"],
      [putty, "putty-private-key"],
      ["redis://:supersecretpass@cache.internal:6379/0", "connection-string"],
      ["ssn: 123456789", "pii-ssn-compact"],
      ["NHS number 943 476 5919", "pii-uk-nhs"],
      ["postcode SW1A 1AA", "pii-uk-postcode"],
      ["SIN 130-692-544", "pii-ca-sin"],
      ["PAN ABCDE1234F", "pii-in-pan"],
      ["CPF 529.982.247-25", "pii-br-cpf"],
      ["routing 021000021", "pii-us-aba-routing"],
      ["L898902C36UTO7408122F1204159ZE184226B<<<<<10", "pii-passport-mrz"],
      ["Mail to P.O. Box 4812", "pii-po-box"],
      ["123 Maple Street Apt 4B", "pii-street-address"],
      [`mac address ${"AB".repeat(6)}`, "pii-customer-mac"],
      ["マイナンバー 123456789018", "pii-mynumber-jp"],
      ["Steuer-ID 86095742719", "pii-steuer-id-de"],
    ] as const) {
      expect([id, scan(text).some((f) => f.ruleId === id)]).toEqual([id, true]);
    }
    // Context-gated bare numbers/hex, bad IPv4, asset names, and MIME types stay clean.
    expect(scan("id 123456789018").some((f) => f.ruleId === "pii-mynumber-jp")).toBe(false);
    expect(scan("id 86095742719").some((f) => f.ruleId === "pii-steuer-id-de")).toBe(false);
    expect(scan("AB".repeat(6)).some((f) => f.ruleId === "pii-customer-mac")).toBe(false);
    expect(scan("ip 999.999.999.999").some((f) => f.ruleId === "pii-ipv4-public")).toBe(false);
    expect(scan("icon@2x.png").some((f) => f.ruleId === "pii-customer-email")).toBe(false);
    expect(
      scan("token=application/x-www-form-urlencoded").some((f) => f.ruleId === "env-assignment"),
    ).toBe(false);
    // Spaced od -c inventory match exercises hasSpacedTriple prefilter.
    setRuntimeInventory([{ id: "rt-host", literal: "ZQXHOST", match: "token" }]);
    try {
      expect(
        scan("0000000   Z   Q   X   H   O   S   T").some(
          (f) => f.ruleId === "pii-inventory-rt-host",
        ),
      ).toBe(true);
      expect(
        scan("plain prose with no spaced chars").some((f) => f.ruleId === "pii-inventory-rt-host"),
      ).toBe(false);
    } finally {
      setRuntimeInventory([]);
    }
  });
});

describe("rules added at runtime", () => {
  // Pushed onto RULES for one test and removed after, so the scan drivers see
  // a rule the shipped config never has.
  function withRule<T>(config: Parameters<typeof compileRule>[0], work: () => T): T {
    const rule = compileRule(config);
    RULES.push(rule);
    try {
      return work();
    } finally {
      RULES.splice(RULES.indexOf(rule), 1);
    }
  }
  // Exponential backtracking. JavaScriptCore gives up on it after about
  // 900ms, past the 500ms a window grants one rule.
  const POISON = {
    id: "fixture-poison",
    description: "fixture",
    regex: "(a+)+b",
    category: "secret" as const,
  };
  const poisoned = (tag: string) => `${tag} ${"a".repeat(40)}c`;

  it("drops a match whose nearby words say it is not the rule's kind", () => {
    const rule = {
      id: "fixture-exclude",
      description: "fixture",
      regex: "zzfixture\\d+",
      category: "secret" as const,
      excludeContext: ["skip"],
    };
    withRule(rule, () => {
      expect(scan("skip zzfixture1").some((f) => f.ruleId === rule.id)).toBe(false);
      expect(scan("keep zzfixture1").some((f) => f.ruleId === rule.id)).toBe(true);
    });
  });

  it("omits a window whose rule trips, and the rest once the envelope is spent", () => {
    withRule(POISON, () => {
      const tripped = poisoned("tripped");
      expect(withScanBudget(() => scanWindows(tripped), 3_000).trips).toEqual([
        { start: 0, end: tripped.length },
      ]);
      const spent = poisoned("spent");
      expect(withScanBudget(() => scanWindows(spent), 300).trips).toEqual([
        { start: 0, end: spent.length },
      ]);
    });
  }, 30_000);

  it("redacts through tripped windows", () => {
    withRule(POISON, () => {
      const text = `tripped ${"a".repeat(40)}c`;
      const result = withScanBudget(() => redactText(text), 5_000);
      expect(result.hits).toBeGreaterThan(0);
    });
  }, 30_000);
});

it("finds an inventory word straight after an escaped newline, not inside a word", () => {
  const { regex } = compileInventoryEntry({ id: "h", literal: "zqxlab", match: "token" });
  const found = (text: string) => [...text.matchAll(regex)].length;
  expect(["a\\nzqxlab", "a\\tzqxlab\\n", "anzqxlab", "a_zqxlab"].map(found)).toEqual([1, 1, 0, 1]);
});
