import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import type { InventoryEntry } from "./rules.ts";
import { looksLikeAlias } from "./aliases.ts";
import { assert } from "./assert.ts";

// Single-label names that fire on ordinary prose or distro defaults.
export const GENERIC = new Set([
  "localhost",
  "local",
  "linux",
  "darwin",
  "windows",
  "ubuntu",
  "debian",
  "fedora",
  "nixos",
  "host",
  "hostname",
  "user",
  "username",
  "admin",
  "root",
  "nobody",
  "test",
  "testing",
  "dev",
  "devel",
  "docker",
  "container",
  "guest",
  "pi",
  "me",
  "self",
  "owner",
  "home",
  "users",
  "www",
  "api",
  "app",
  "box",
  "pc",
  "mac",
  "srv",
  "nas",
  "lab",
  "node",
  "server",
  // Service accounts in SSH configs and cloud images, not people.
  "git",
  "ec2-user",
  "centos",
  "core",
  "alpine",
  "vagrant",
  "azureuser",
  "opc",
  "bitnami",
  "deploy",
  "runner",
  // Search domains routers and distros hand out.
  "lan",
  "localdomain",
  "home.arpa",
  "internal",
  "intranet",
]);

// Public forges and SSH endpoints: naming them reveals nothing about you.
const PUBLIC_HOSTS = new Set([
  "github.com",
  "ssh.github.com",
  "gist.github.com",
  "gitlab.com",
  "altssh.gitlab.com",
  "bitbucket.org",
  "altssh.bitbucket.org",
  "codeberg.org",
  "gitea.com",
  "sr.ht",
  "git.sr.ht",
  "notabug.org",
  "launchpad.net",
  "git.launchpad.net",
  "ssh.dev.azure.com",
  "vs-ssh.visualstudio.com",
  "dev.azure.com",
  "source.developers.google.com",
  "huggingface.co",
  "hf.co",
  "aur.archlinux.org",
  "salsa.debian.org",
  "gitlab.gnome.org",
  "invent.kde.org",
  "git.kernel.org",
]);

// Mail providers anyone can sign up to: the domain of an address there says
// nothing about who you work for.
const FREE_MAIL = new Set([
  "gmail.com",
  "googlemail.com",
  "outlook.com",
  "hotmail.com",
  "live.com",
  "msn.com",
  "yahoo.com",
  "icloud.com",
  "me.com",
  "mac.com",
  "aol.com",
  "proton.me",
  "protonmail.com",
  "pm.me",
  "tutanota.com",
  "tuta.io",
  "fastmail.com",
  "hey.com",
  "zoho.com",
  "gmx.com",
  "gmx.de",
  "gmx.net",
  "web.de",
  "mail.com",
  "yandex.com",
  "yandex.ru",
  "qq.com",
  "163.com",
]);

// Second-level labels under which a country suffix takes two labels
// (acme.co.uk), so the organisation is the label before both.
const SECOND_LEVEL = /^(?:co|com|ac|org|net|gov|edu|ne|or)$/;

// The registrable domain of a git email (eng.acme.com gives acme.com), unless
// it belongs to a free provider, a forge's noreply relay or an example.
export function mailDomain(email: string | undefined): string | undefined {
  const at = email?.lastIndexOf("@") ?? -1;
  if (!email || at < 0) return;
  const labels = email
    .slice(at + 1)
    .trim()
    .toLowerCase()
    .replace(/\.$/, "")
    .split(".");
  if (labels.length < 2 || labels.some((l) => !/^[a-z0-9-]+$/.test(l))) return;
  const n = labels.length;
  const suffix = n >= 3 && SECOND_LEVEL.test(labels[n - 2]!) ? 2 : 1;
  const domain = labels.slice(Math.max(0, n - 1 - suffix)).join(".");
  if (FREE_MAIL.has(domain) || PUBLIC_HOSTS.has(domain)) return;
  if (/^example\.(?:com|org|net)$/.test(domain)) return;
  return domain;
}

// Upper bound per source, so a huge generated SSH config cannot flood the
// rule list (each entry is one regex on every scan).
const MAX_PER_SOURCE = 100;

// Inert template tokens from user-config.example.json — matching them would
// tokenize documentation, not a person.
const EXAMPLE_LITERALS = new Set([
  "jane",
  "exampleperson",
  "examplehandle",
  "example_handle",
  "examplecorp",
  "homessid",
  "example",
  "jane exampleperson",
  "example team",
]);

export interface GitIdentity {
  name?: string | undefined;
  email?: string | undefined;
}

export interface RuntimeIdentity {
  username?: string;
  hostname?: string;
  homedir?: string;
  gitName?: string | undefined;
  gitEmail?: string | undefined;
  // user.name and user.email of each file the global git config includes.
  gitIncluded?: GitIdentity[];
  // From ~/.ssh/config: Host aliases, HostName values, User values.
  sshHosts?: string[];
  sshHostNames?: string[];
  sshUsers?: string[];
  // Hosts of the current repository's git remotes.
  gitHosts?: string[];
  // Owners (user or org) of SSH remotes on public forges.
  gitOwners?: string[];
  // Wi-Fi networks: saved and in range, from NetworkManager or iwgetid.
  ssids?: string[];
  // resolv.conf search and domain entries.
  searchDomains?: string[];
  // Names and addresses of /etc/hosts entries that are not loopback.
  etcHosts?: string[];
  // Tailscale MagicDNS names: this machine, its peers, the tailnet suffix.
  tailnetNames?: string[];
  // Registries, clusters and portals from npm, pip, docker, kube, netrc, aws.
  toolHosts?: string[];
  // AWS account numbers from ~/.aws: role ARNs and SSO settings.
  awsAccounts?: string[];
}

export function identityFromOs(): RuntimeIdentity {
  const out: RuntimeIdentity = {};
  try {
    out.username = os.userInfo().username;
  } catch {
    // Missing passwd entry is not fatal. Skip that field.
  }
  try {
    out.hostname = os.hostname();
  } catch {
    //
  }
  try {
    out.homedir = os.homedir();
  } catch {
    //
  }
  return out;
}

function isEphemeralHome(home: string): boolean {
  const n = home.replace(/\\/g, "/").toLowerCase();
  return (
    n === "/tmp" ||
    n.startsWith("/tmp/") ||
    n.startsWith("/private/tmp/") ||
    n.includes("/var/folders/")
  );
}

function usableLiteral(value: string | undefined): string | undefined {
  const v = value?.trim();
  if (!v || [...v].length < 3) return;
  if (v.includes("\0") || v.includes("\n")) return;
  if (/__ITHILDIN_[A-Z]+_\d+__/.test(v) || looksLikeAlias(v)) return;
  const lower = v.toLowerCase();
  if (GENERIC.has(lower) || EXAMPLE_LITERALS.has(lower)) return;
  return v;
}

// Up to MAX_PER_SOURCE non-public hosts from one source, numbered by kind.
function addInfraHosts(
  prefix: string,
  hosts: string[] | undefined,
  addCaseless: (id: string, literal: string) => void,
  short = true,
): void {
  let n = 0;
  for (const raw of hosts ?? []) {
    if (n >= MAX_PER_SOURCE) break;
    const host = raw.trim().replace(/\.$/, "");
    if (!host || PUBLIC_HOSTS.has(host.toLowerCase()) || !usableLiteral(host)) continue;
    n++;
    const kind = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)
      ? "ip"
      : host.includes(":")
        ? "ipv6"
        : "host";
    addCaseless(`${prefix}-${kind}-${n}`, host);
    if (short && kind === "host" && host.includes("."))
      addCaseless(`${prefix}-host-short-${n}`, host.slice(0, host.indexOf(".")));
  }
}

// Infrastructure names, and the domain your own address is at.
function addInfraIdentity(
  identity: RuntimeIdentity,
  add: (id: string, literal: string) => void,
): void {
  addInfraHosts("runtime-ssh", identity.sshHosts, add);
  addInfraHosts("runtime-ssh-hostname", identity.sshHostNames, add);
  addInfraHosts("runtime-git", identity.gitHosts, add);
  let owner = 0;
  for (const name of identity.gitOwners ?? []) add(`runtime-git-owner-${++owner}`, name);
  addInfraHosts("runtime-etc-hosts", identity.etcHosts, add);
  addInfraHosts("runtime-search-domain", identity.searchDomains, add);
  addInfraHosts("runtime-tailnet", identity.tailnetNames, add);
  // Whole hosts only: a registry's first label is npm, k8s or registry,
  // which as a word of its own is everywhere.
  addInfraHosts("runtime-tool", identity.toolHosts, add, false);
  let n = 0;
  for (const account of identity.awsAccounts ?? []) add(`runtime-aws-account-${++n}`, account);
  // A work or personal domain sits under a public suffix, so no structural
  // rule sees git.acme.com; the domain of your own address names it. The id
  // avoids "email" so the stand-in is minted as a host.
  const emails = [identity.gitEmail, ...(identity.gitIncluded ?? []).map((g) => g.email)];
  emails.forEach((email, i) => {
    const domain = mailDomain(email);
    if (!domain) return;
    const n = i === 0 ? "" : `-${i + 1}`;
    add(`runtime-mail-host${n}`, domain);
    add(`runtime-mail-host-short${n}`, domain.slice(0, domain.indexOf(".")));
  });
}

export function collectRuntimeIdentity(identity: RuntimeIdentity): InventoryEntry[] {
  const out: InventoryEntry[] = [];
  const seen = new Set<string>();
  const add = (id: string, literal: string | undefined, match: "token" | "phrase" = "token") => {
    const v = usableLiteral(literal);
    if (!v || seen.has(v)) return;
    seen.add(v);
    out.push({ id, literal: v, match, caseSensitive: false });
  };

  add("runtime-user", identity.username);

  const host = usableLiteral(identity.hostname);
  if (host) {
    add("runtime-host", host);
    if (host.includes(".")) add("runtime-host-short", host.slice(0, host.indexOf(".")));
  }

  const home = identity.homedir?.trim();
  if (home && !isEphemeralHome(home)) {
    add("runtime-home", home, "phrase");
    add(
      "runtime-home-user",
      home
        .replace(/[\\/]+$/, "")
        .split(/[\\/]/)
        .pop(),
    );
  }

  const gits = [
    { name: identity.gitName, email: identity.gitEmail },
    ...(identity.gitIncluded ?? []),
  ];
  gits.forEach((git, i) => {
    const n = i === 0 ? "" : `-${i + 1}`;
    const gitName = git.name?.trim();
    if (gitName && gitName.includes(" ")) add(`runtime-git-name${n}`, gitName, "phrase");
    else add(`runtime-git-name${n}`, gitName);
    const gitEmail = git.email?.trim();
    if (gitEmail && !gitEmail.toLowerCase().endsWith("@example.com"))
      add(`runtime-git-email${n}`, gitEmail);
  });

  // Infrastructure names. Hostnames match case-insensitively (DNS does).
  const addCaseless = (id: string, literal: string) => {
    const v = usableLiteral(literal);
    if (!v || seen.has(v.toLowerCase())) return;
    seen.add(v.toLowerCase());
    out.push({ id, literal: v, match: "token", caseSensitive: false });
  };
  addInfraIdentity(identity, addCaseless);
  let users = 0;
  for (const user of identity.sshUsers ?? []) {
    if (users >= MAX_PER_SOURCE) break;
    if (!usableLiteral(user)) continue;
    users++;
    add(`runtime-ssh-user-${users}`, user);
  }
  // SSIDs are free text: exact case, and a token only where one starts.
  let ssids = 0;
  for (const ssid of identity.ssids ?? []) {
    if (ssids >= MAX_PER_SOURCE) break;
    if (!usableLiteral(ssid)) continue;
    ssids++;
    add(`runtime-ssid-${ssids}`, ssid);
  }

  return out;
}

export function identityFromGit(
  get: (key: string) => string | undefined = readGitConfig,
  run: RunCommand = runCommand,
): Pick<RuntimeIdentity, "gitName" | "gitEmail" | "gitIncluded"> {
  return {
    gitName: get("user.name"),
    gitEmail: get("user.email"),
    gitIncluded: includedGitIdentities(run),
  };
}

// An includeIf "gitdir:..." applies only inside its tree, and the proxy runs
// from home, outside them all: plain git config there sees none of a work or
// personal identity. So each included file is read whole instead.
export function includedGitIdentities(run: RunCommand = runCommand): GitIdentity[] {
  const regexp = "^include(if\\..*)?\\.path$";
  const listed = run("git", [
    ...["config", "--global", "-z", "--show-origin", "--type=path"],
    ...["--get-regexp", regexp],
  ]);
  // -z: origin NUL, then key LF value NUL, so a path may hold spaces.
  const fields = (listed ?? "").split("\0");
  const files = new Set<string>();
  for (let i = 0; i + 1 < fields.length; i += 2) {
    const origin = fields[i]!.replace(/^file:/, "");
    const entry = fields[i + 1]!;
    const at = entry.indexOf("\n");
    if (at < 0 || at === entry.length - 1) continue;
    files.add(path.resolve(path.dirname(origin), entry.slice(at + 1)));
  }
  const found: GitIdentity[] = [];
  for (const file of [...files].slice(0, MAX_PER_SOURCE)) {
    const get = (key: string) =>
      run("git", ["config", "--file", file, "--get", key])?.trim() || undefined;
    const identity = { name: get("user.name"), email: get("user.email") };
    if (identity.name || identity.email) found.push(identity);
  }
  return found;
}

function readGitConfig(key: string): string | undefined {
  const value = runCommand("git", ["config", "--get", key])?.trim();
  return value ? value : undefined;
}

// stdout of a short command, or undefined when it is missing, fails or hangs.
export type RunCommand = (command: string, args: string[], cwd?: string) => string | undefined;

// A command that hangs or floods is treated as missing, never waited out.
const COMMAND_TIMEOUT_MS = 1500;
const COMMAND_OUTPUT_BYTES_MAX = 1 << 20;

function runCommand(command: string, args: string[], cwd?: string): string | undefined {
  try {
    const result = spawnSync(command, args, {
      cwd,
      encoding: "utf8",
      timeout: COMMAND_TIMEOUT_MS,
      maxBuffer: COMMAND_OUTPUT_BYTES_MAX,
      stdio: ["ignore", "pipe", "ignore"],
    });
    return result.status === 0 ? result.stdout : undefined;
  } catch {
    return;
  }
}

// ~/.ssh/config: concrete Host aliases (no wildcards or negations), HostName
// and User values, following Include (relative to ~/.ssh, last-segment
// globs). Token-expanded values (%h) are skipped. Values never leave this
// process: they become in-memory match rules only.
export function identityFromSsh(
  home = os.homedir(),
  read: (file: string) => string | undefined = readTextFile,
  list: (dir: string) => string[] = listDir,
): Pick<RuntimeIdentity, "sshHosts" | "sshHostNames" | "sshUsers"> {
  const sshDir = path.join(home, ".ssh");
  const hosts: string[] = [];
  const hostNames: string[] = [];
  const users: string[] = [];
  const visited = new Set<string>();
  const visit = (file: string, depth: number) => {
    if (depth > 5 || visited.has(file)) return;
    visited.add(file);
    const text = read(file);
    if (text === undefined) return;
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.replace(/(^|\s)#.*$/, "").trim();
      const match = /^(\S+?)(?:\s*=\s*|\s+)(.+)$/.exec(line);
      if (!match) continue;
      const keyword = (match[1] ?? "").toLowerCase();
      const values = (match[2] ?? "")
        .split(/\s+/)
        .map((value) => value.replace(/^"(.*)"$/, "$1"))
        .filter(Boolean);
      if (keyword === "host") {
        for (const value of values) if (!/[*?!%]/.test(value)) hosts.push(value);
      } else if (keyword === "hostname") {
        if (values[0] && !values[0].includes("%")) hostNames.push(values[0]);
      } else if (keyword === "user") {
        if (values[0] && !values[0].includes("%")) users.push(values[0]);
      } else if (keyword === "include") {
        for (const value of values) {
          const target = value.startsWith("~/")
            ? path.join(home, value.slice(2))
            : path.resolve(sshDir, value);
          const base = path.basename(target);
          if (!/[*?]/.test(base)) {
            visit(target, depth + 1);
            continue;
          }
          const pattern = new RegExp(
            `^${base
              .replace(/[.+^${}()|[\]\\]/g, "\\$&")
              .replace(/\*/g, ".*")
              .replace(/\?/g, ".")}$`,
          );
          for (const name of list(path.dirname(target)).sort())
            if (pattern.test(name)) visit(path.join(path.dirname(target), name), depth + 1);
        }
      }
    }
  };
  visit(path.join(sshDir, "config"), 0);
  return { sshHosts: hosts, sshHostNames: hostNames, sshUsers: users };
}

// Host part of each git remote URL: scp-style (user@host:path), ssh://,
// https://, git://. Local paths and file:// have no host.
export function gitRemoteHost(url: string): string | undefined {
  const trimmed = url.trim();
  const scheme = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/]*@)?(\[[^\]]+\]|[^/:?#]+)/i.exec(trimmed);
  if (scheme) return /^file:/i.test(trimmed) ? undefined : scheme[1]?.replace(/^\[|\]$/g, "");
  const scp = /^(?:[^@/\s]+@)?([^/:\s]+):(?!\/\/)/.exec(trimmed);
  return scp && !/^[a-z]$/i.test(scp[1] ?? "") ? scp[1] : undefined;
}

// Owner of a remote on a public forge, from an SSH URL only: you clone over
// SSH what you can push to, so that owner is you or your organisation,
// where an https clone is as often someone else's public project. A private
// host is masked whole already.
export function gitRemoteOwner(url: string): string | undefined {
  const trimmed = url.trim();
  const ssh =
    /^ssh:\/\/(?:[^@/]*@)?([^/:]+)(?::\d+)?\/([^/]+)\//i.exec(trimmed) ??
    /^(?:[^@/\s]+@)?([^/:\s]+):\/?([^/\s]+)\//.exec(trimmed);
  if (!ssh || !PUBLIC_HOSTS.has((ssh[1] ?? "").toLowerCase())) return;
  return ssh[2];
}

export function identityFromGitRemotes(
  cwd = process.cwd(),
  urls: () => string[] = () => readGitRemoteUrls(cwd),
): Pick<RuntimeIdentity, "gitHosts" | "gitOwners"> {
  const found = urls();
  const all = (pick: (url: string) => string | undefined) =>
    found.flatMap((url) => {
      const value = pick(url);
      return value ? [value] : [];
    });
  return { gitHosts: all(gitRemoteHost), gitOwners: [...new Set(all(gitRemoteOwner))] };
}

function readGitRemoteUrls(cwd: string): string[] {
  const out = runCommand("git", ["config", "--get-regexp", "^remote\\..*\\.(push)?url$"], cwd);
  return (out ?? "").split("\n").flatMap((line) => {
    const url = line.split(/\s+/)[1];
    return url ? [url] : [];
  });
}

// Remote hosts of every repository under the roots (default: home), for a
// process like the proxy that serves every project at once. Hidden
// directories and dependency trees are skipped, and a repository is not
// descended into. Depth and directory count are bounded so a huge home
// cannot stall startup.
const REPO_SCAN_DEPTH_MAX = 4;
const REPO_SCAN_DIRS_MAX = 5000;
const SKIP_DIRS = new Set(["node_modules", "vendor", "target", "dist", "build", "result"]);

export function identityFromRepos(
  roots: string[] = [os.homedir()],
  list: (dir: string) => Array<{ name: string; dir: boolean }> = listEntries,
  read: (file: string) => string | undefined = readTextFile,
): Pick<RuntimeIdentity, "gitHosts" | "gitOwners"> {
  const hosts = new Set<string>();
  const owners = new Set<string>();
  const done = () => ({ gitHosts: [...hosts], gitOwners: [...owners] });
  assert(roots.length > 0, "repo scan has a root");
  let budget = REPO_SCAN_DIRS_MAX;
  let level = roots.map((root) => path.resolve(root));
  for (let depth = 0; depth <= REPO_SCAN_DEPTH_MAX && level.length > 0; depth++) {
    const next: string[] = [];
    for (const dir of level) {
      if (budget-- <= 0 || hosts.size >= MAX_PER_SOURCE) return done();
      const entries = list(dir);
      if (entries.some((entry) => entry.name === ".git" && entry.dir)) {
        for (const url of remoteUrls(read(path.join(dir, ".git", "config")) ?? "")) {
          const host = gitRemoteHost(url);
          if (host) hosts.add(host);
          const owner = gitRemoteOwner(url);
          if (owner && owners.size < MAX_PER_SOURCE) owners.add(owner);
        }
        continue;
      }
      for (const entry of entries)
        if (entry.dir && !entry.name.startsWith(".") && !SKIP_DIRS.has(entry.name))
          next.push(path.join(dir, entry.name));
    }
    level = next;
  }
  return done();
}

// url and pushurl values of [remote "…"] sections in a git config file.
export function remoteUrls(config: string): string[] {
  const urls: string[] = [];
  let inRemote = false;
  for (const raw of config.split(/\r?\n/)) {
    const line = raw.replace(/(^|\s)[#;].*$/, "").trim();
    if (line.startsWith("[")) inRemote = /^\[remote\s+"/i.test(line);
    else if (inRemote) {
      const match = /^(?:push)?url\s*=\s*"?([^"]+?)"?$/i.exec(line);
      if (match?.[1]) urls.push(match[1]);
    }
  }
  return urls;
}

// Wi-Fi networks this machine knows. NetworkManager lists saved connections
// (named for their SSID unless renamed) and networks in range from its
// cache, without a rescan; iwgetid names the one in use elsewhere.
export function identityFromWifi(run: RunCommand = runCommand): Pick<RuntimeIdentity, "ssids"> {
  const ssids = new Set<string>();
  for (const line of (run("nmcli", ["-t", "-f", "NAME,TYPE", "connection", "show"]) ?? "").split(
    "\n",
  )) {
    const [name, type] = nmcliFields(line);
    if (ssids.size >= MAX_PER_SOURCE) break;
    if (name && type === "802-11-wireless") ssids.add(name);
  }
  for (const line of (
    run("nmcli", ["-t", "-f", "IN-USE,SSID", "device", "wifi", "list", "--rescan", "no"]) ?? ""
  ).split("\n")) {
    const [inUse, ssid] = nmcliFields(line);
    if (ssids.size >= MAX_PER_SOURCE) break;
    if (inUse === "*" && ssid) ssids.add(ssid);
  }
  const current = run("iwgetid", ["-r"])?.trim();
  if (current) ssids.add(current);
  return { ssids: [...ssids] };
}

// nmcli -t output: fields joined by ':', with ':' and '\\' in values escaped.
export function nmcliFields(line: string): string[] {
  const fields: string[] = [];
  let field = "";
  for (let i = 0; i < line.length; i++) {
    const char = line[i]!;
    if (char === "\\" && i + 1 < line.length) field += line[++i];
    else if (char === ":") {
      fields.push(field);
      field = "";
    } else field += char;
  }
  fields.push(field);
  assert(fields.length > 0, "an nmcli line has a field");
  return fields;
}

// resolv.conf search domains, and /etc/hosts entries a user added: loopback,
// blocklist (0.0.0.0) and IPv6 multicast lines are the distro's, not yours.
export function identityFromNetworkFiles(
  read: (file: string) => string | undefined = readTextFile,
): Pick<RuntimeIdentity, "searchDomains" | "etcHosts"> {
  const searchDomains: string[] = [];
  for (const raw of (read("/etc/resolv.conf") ?? "").split(/\r?\n/)) {
    const [keyword, ...values] = raw
      .replace(/[#;].*$/, "")
      .trim()
      .split(/\s+/);
    if (searchDomains.length >= MAX_PER_SOURCE) break;
    if (keyword === "search" || keyword === "domain") searchDomains.push(...values);
  }
  const etcHosts: string[] = [];
  for (const raw of (read("/etc/hosts") ?? "").split(/\r?\n/)) {
    if (etcHosts.length >= MAX_PER_SOURCE) break;
    const [address, ...names] = raw.replace(/#.*$/, "").trim().split(/\s+/);
    if (!address || names.length === 0) continue;
    if (/^(?:127\.|0\.0\.0\.0$|::1?$|f[ef][0-9a-f]{2}:)/i.test(address)) continue;
    etcHosts.push(address);
    for (const name of names) if (!/^(?:ip6-|localhost)/i.test(name)) etcHosts.push(name);
  }
  return { searchDomains, etcHosts };
}

// Registries and endpoints every machine talks to: listing them would mask
// ordinary install output.
const PUBLIC_REGISTRIES = new Set([
  "registry.npmjs.org",
  "registry.yarnpkg.com",
  "npm.pkg.github.com",
  "pypi.org",
  "pypi.python.org",
  "files.pythonhosted.org",
  "test.pypi.org",
  "docker.io",
  "index.docker.io",
  "registry-1.docker.io",
  "ghcr.io",
  "gcr.io",
  "quay.io",
  "public.ecr.aws",
  "mcr.microsoft.com",
  "api.github.com",
  "kubernetes.docker.internal",
  "localhost",
]);

// Host of a URL, or the value itself when it is already a bare host.
function hostOf(value: string): string | undefined {
  const v = value.trim().replace(/^["']|["']$/g, "");
  const url = /^(?:[a-z][a-z0-9+.-]*:)?\/\/(?:[^@/]*@)?(\[[^\]]+\]|[^/:?#\s]+)/i.exec(v);
  const host = (url ? url[1] : /^[a-z0-9.-]+$/i.test(v) ? v : undefined)?.toLowerCase();
  if (!host || !host.includes(".") || PUBLIC_REGISTRIES.has(host)) return;
  return host;
}

// Hosts from the configs of the tools that talk to private infrastructure,
// whose output (npm install, docker pull, kubectl) prints them even when the
// file itself is withheld: npm and pip registries, docker auths, kube
// clusters, netrc machines and AWS SSO portals. Never the tokens beside
// them. AWS account numbers come too, from role ARNs and SSO settings.
export function identityFromToolConfigs(
  home = os.homedir(),
  read: (file: string) => string | undefined = readTextFile,
): Pick<RuntimeIdentity, "toolHosts" | "awsAccounts"> {
  const hosts = new Set<string>();
  const accounts = new Set<string>();
  const take = (value: string | undefined) => {
    const host = value && hostOf(value);
    if (host && hosts.size < MAX_PER_SOURCE) hosts.add(host);
  };
  const lines = (file: string) => (read(path.join(home, file)) ?? "").split(/\r?\n/);
  for (const line of lines(".npmrc")) {
    // registry=URL, @scope:registry=URL, and //host/:_authToken=… keys.
    const m = /^\s*(?:@[^:=\s]+:)?registry\s*=\s*(\S+)|^\s*(\/\/[^/:\s]+)/.exec(line);
    take(m?.[1] ?? m?.[2]);
  }
  for (const file of [".config/pip/pip.conf", ".pip/pip.conf"])
    for (const line of lines(file)) {
      const m = /^\s*(?:extra-)?index-url\s*[=:]\s*(.+)$|^\s*trusted-host\s*[=:]\s*(.+)$/.exec(
        line,
      );
      for (const value of (m?.[1] ?? m?.[2] ?? "").split(/\s+/)) take(value);
    }
  try {
    const docker = JSON.parse(read(path.join(home, ".docker/config.json")) ?? "{}");
    for (const key of [
      ...Object.keys(docker?.auths ?? {}),
      ...Object.keys(docker?.credHelpers ?? {}),
    ])
      take(key);
  } catch {
    // An unreadable docker config names nothing.
  }
  for (const line of lines(".kube/config")) take(/^\s*server:\s*(\S+)/.exec(line)?.[1]);
  for (const line of lines(".netrc"))
    for (const m of line.matchAll(/\bmachine\s+(\S+)/g)) take(m[1]);
  for (const line of [...lines(".aws/config"), ...lines(".aws/credentials")]) {
    take(/^\s*sso_start_url\s*=\s*(\S+)/.exec(line)?.[1]);
    const account =
      /^\s*(?:sso_account_id\s*=\s*|role_arn\s*=\s*arn:aws[a-z-]*:iam::)(\d{12})\b/.exec(line)?.[1];
    if (account && accounts.size < MAX_PER_SOURCE) accounts.add(account);
  }
  return { toolHosts: [...hosts], awsAccounts: [...accounts] };
}

// MagicDNS names from `tailscale status --json`: this machine, its peers,
// and the tailnet suffix (tail1234.ts.net), which is as identifying as a host.
export function identityFromTailscale(
  run: RunCommand = runCommand,
): Pick<RuntimeIdentity, "tailnetNames"> {
  const names = new Set<string>();
  let status: {
    MagicDNSSuffix?: unknown;
    Self?: { DNSName?: unknown };
    Peer?: Record<string, { DNSName?: unknown }>;
  };
  try {
    status = JSON.parse(run("tailscale", ["status", "--json"]) ?? "null") ?? {};
  } catch {
    return { tailnetNames: [] };
  }
  const add = (value: unknown) => {
    if (typeof value !== "string") return;
    const name = value.trim().replace(/\.$/, "");
    if (name) names.add(name);
  };
  add(status.MagicDNSSuffix);
  add(status.Self?.DNSName);
  for (const peer of Object.values(status.Peer ?? {})) {
    if (names.size >= MAX_PER_SOURCE) break;
    add(peer?.DNSName);
  }
  return { tailnetNames: [...names] };
}

function readTextFile(file: string): string | undefined {
  try {
    return readFileSync(file, "utf8");
  } catch {
    return;
  }
}

function listEntries(dir: string): Array<{ name: string; dir: boolean }> {
  try {
    return readdirSync(dir, { withFileTypes: true }).map((entry) => ({
      name: entry.name,
      dir: entry.isDirectory(),
    }));
  } catch {
    return [];
  }
}

function listDir(dir: string): string[] {
  try {
    return readdirSync(dir);
  } catch {
    return [];
  }
}
