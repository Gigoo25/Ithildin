import { describe, expect, it } from "bun:test";
import { isDotenvFile, isSecretFile } from "./secret-files.ts";

describe("isSecretFile", () => {
  it("keeps the existing dotenv class and adds sibling spellings", () => {
    expect(isSecretFile(".env")).toBe(true);
    expect(isSecretFile(".env.local")).toBe(true);
    expect(isSecretFile(".env.production")).toBe(true);
    expect(isSecretFile("config/.env")).toBe(true);
    expect(isSecretFile(".env:img")).toBe(true);
    expect(isSecretFile("prod.env")).toBe(true);
    expect(isSecretFile("staging.env")).toBe(true);
    expect(isSecretFile(".env.example")).toBe(false);
    expect(isSecretFile("foo.env.example")).toBe(false);
  });

  it("blocks private key and credential filenames, not public keys", () => {
    expect(isSecretFile("id_rsa")).toBe(true);
    expect(isSecretFile("secrets/id_rsa")).toBe(true);
    expect(isSecretFile(".ssh/id_ed25519")).toBe(true);
    expect(isSecretFile("id_ed25519_sk")).toBe(true);
    expect(isSecretFile("id_rsa.pub")).toBe(false);
    expect(isSecretFile("id_ed25519.pub")).toBe(false);
    expect(isSecretFile("tls.pem")).toBe(true);
    expect(isSecretFile("tls.p12")).toBe(true);
    expect(isSecretFile("tls.pfx")).toBe(true);
    expect(isSecretFile("service.key")).toBe(true);
    expect(isSecretFile("app.keystore")).toBe(true);
  });

  it("blocks well-known credential path suffixes", () => {
    expect(isSecretFile(".netrc")).toBe(true);
    expect(isSecretFile(".npmrc")).toBe(true);
    expect(isSecretFile(".pypirc")).toBe(true);
    expect(isSecretFile("credentials.json")).toBe(true);
    expect(isSecretFile("kubeconfig")).toBe(true);
    expect(isSecretFile(".kube/config")).toBe(true);
    expect(isSecretFile(".config/gh/hosts.yml")).toBe(true);
    expect(isSecretFile(".config/gh/hosts.yaml")).toBe(true);
    expect(isSecretFile(".config/gcloud/application_default_credentials.json")).toBe(true);
    expect(isSecretFile(".docker/config.json")).toBe(true);
    // Root-level relative spellings carry no leading separator; they must
    // still match the same credential paths as "./" and nested spellings.
    expect(isSecretFile("application_default_credentials.json")).toBe(true);
    expect(isSecretFile("kube/config")).toBe(true);
    expect(isSecretFile("gh/hosts.yml")).toBe(true);
    expect(isSecretFile("gh/hosts.yaml")).toBe(true);
    expect(isSecretFile("docker/config.json")).toBe(true);
    expect(isSecretFile("hosts.yml")).toBe(false);
    expect(isSecretFile("src/config.json")).toBe(false);
    expect(isDotenvFile(".env.local")).toBe(true);
    expect(isDotenvFile("prod.env")).toBe(true);
    expect(isDotenvFile("id_rsa")).toBe(false);
  });

  it("blocks cloud, CLI, vault, key and system credential paths", () => {
    for (const file of [
      ".git-credentials",
      ".pgpass",
      ".my.cnf",
      ".vault-token",
      ".htpasswd",
      "config/master.key",
      "config/credentials.yml.enc",
      "infra/terraform.tfstate",
      "infra/terraform.tfstate.backup",
      "deploy/secrets.yaml",
      "deploy/secrets.yml",
      "deploy/secrets.json",
      "deploy/secrets.toml",
      "ssh/server.ppk",
      "certs/keystore.jks",
      "pass/vault.kdbx",
      "apple/AuthKey.p8",
      ".aws/credentials",
      ".config/glab-cli/config.yml",
      ".terraform.d/credentials.tfrc.json",
      ".config/gcloud/credentials.db",
      ".config/gcloud/legacy_credentials/user/adc.json",
      ".azure/msal_token_cache.json",
      ".gnupg/private-keys-v1.d/key.key",
      ".gnupg/secring.gpg",
      ".config/sops/age/keys.txt",
      ".config/rclone/rclone.conf",
      ".cargo/credentials.toml",
      ".gem/credentials",
      ".composer/auth.json",
      ".local/share/opencode/auth.json",
      ".codex/auth.json",
      ".fly/config.yml",
      ".config/doctl/config.yaml",
      "/etc/shadow",
      "/etc/wireguard/wg0.conf",
      "/etc/NetworkManager/system-connections/Home.nmconnection",
    ]) {
      expect([file, isSecretFile(file)]).toEqual([file, true]);
    }
    expect(isSecretFile("secrets.yaml.example")).toBe(false);
    expect(isSecretFile("app/credentials.ts")).toBe(false);
  });

  it("accepts empty and ordinary paths", () => {
    expect(isSecretFile("")).toBe(false);
    expect(isSecretFile("README.md")).toBe(false);
    expect(isSecretFile("src/index.ts")).toBe(false);
  });
});
