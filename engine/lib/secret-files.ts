// Closed list of files whose contents are treated as secrets even when the
// values have no detectable shape. Callers expand shell spellings first
// (variables, braces, globs; see commandPathCandidates in index.ts). Computed
// names (base64, $(...) output) stay out of scope, same as the inventory guard.

const SECRET_BASENAMES = new Set([
  ".env",
  ".netrc",
  ".npmrc",
  ".pypirc",
  ".git-credentials",
  ".pgpass",
  ".my.cnf",
  ".vault-token",
  ".htpasswd",
  "credentials.json",
  "credentials.yml.enc",
  "master.key",
  "kubeconfig",
  "rclone.conf",
]);

const SSH_PRIVATE_KEY = /^id_(?:rsa|ed25519|ecdsa|dsa)(?:_[a-z0-9_-]+)?$/i;
const SECRET_SUFFIX = /\.(?:pem|p12|pfx|key|keystore|ppk|jks|kdbx|p8|tfstate)$/i;
const SECRETS_DATA_FILE = /^secrets\.(?:ya?ml|json|toml)$/i;
const ENV_EXAMPLE = /^\.env\.example$/i;
const ENV_EXAMPLE_SUFFIX = /\.env\.example$/i;

const SECRET_PATH_PATTERNS: readonly RegExp[] = [
  /\/application_default_credentials\.json$/,
  /\/(?:gh\/hosts|glab-cli\/config)\.ya?ml$/,
  /\/\.?kube\/config$/,
  /\/\.?docker\/config\.json$/,
  /\/\.aws\/credentials$/,
  /\/\.?terraform\.d\/credentials\.tfrc\.json$/,
  /\/gcloud\/(?:[^/]*credentials[^/]*\.db|legacy_credentials\/)/,
  /\/\.azure\/[^/]*token/,
  /\/\.gnupg\/(?:private-keys-v1\.d\/|secring\.gpg$)/,
  /\/sops\/age\/keys\.txt$/,
  /\/\.cargo\/credentials(?:\.toml)?$/,
  /\/\.gem\/credentials$/,
  /\/\.composer\/auth\.json$/,
  /\/(?:opencode|\.codex)\/auth\.json$/,
  /\/\.fly\/config\.yml$/,
  /\/doctl\/config\.yaml$/,
  /^\/etc\/shadow$/,
  /^\/etc\/wireguard\/[^/]+\.conf$/,
  /^\/etc\/networkmanager\/system-connections\/.+/,
];

function candidates(filePath: string): string[] {
  return filePath.split(/[?:]/).filter(Boolean);
}

function basename(posixPath: string): string {
  const parts = posixPath.split("/");
  return parts[parts.length - 1] ?? "";
}

function isEnvExample(name: string): boolean {
  return ENV_EXAMPLE.test(name) || ENV_EXAMPLE_SUFFIX.test(name);
}

function isDotenvName(base: string): boolean {
  if (!base || isEnvExample(base)) return false;
  const lower = base.toLowerCase();
  return lower === ".env" || lower.startsWith(".env.") || /\.env$/i.test(base);
}

export function isDotenvFile(filePath: string): boolean {
  if (!filePath) return false;
  return candidates(filePath).some((candidate) =>
    isDotenvName(basename(candidate.replace(/\\/g, "/"))),
  );
}

export function isSecretFile(filePath: string): boolean {
  if (!filePath) return false;
  return candidates(filePath).some((candidate) => {
    const normalized = candidate.replace(/\\/g, "/");
    const base = basename(normalized);
    if (!base || isEnvExample(base)) return false;
    if (base.toLowerCase().endsWith(".pub")) return false;
    if (isDotenvName(base)) return true;
    const lower = base.toLowerCase();
    if (SECRET_BASENAMES.has(lower)) return true;
    if (lower === "terraform.tfstate" || lower.startsWith("terraform.tfstate.")) return true;
    if (SSH_PRIVATE_KEY.test(base) || SECRET_SUFFIX.test(base) || SECRETS_DATA_FILE.test(base))
      return true;
    // Prefix a single separator so both relative ("kube/config") and absolute
    // ("/etc/shadow") paths match the suffix and root rules below.
    const pathLower = `/${normalized.replace(/^\/+/, "")}`.toLowerCase();
    return SECRET_PATH_PATTERNS.some((pattern) => pattern.test(pathLower));
  });
}
