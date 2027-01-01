import { GENERIC } from "./runtime-inventory.ts";

// Accounts that images, dev containers and build services create. A home
// directory under one of these, or under a generic name above, names no one.
const SERVICE_ACCOUNTS = new Set([
  "vscode",
  "codespace",
  "coder",
  "gitpod",
  "jovyan",
  "linuxbrew",
  "builder",
  "build",
  "jenkins",
  "circleci",
  "travis",
  "postgres",
  "www-data",
  "appuser",
]);

export function isGenericAccount(name: string): boolean {
  const lower = name.toLowerCase();
  return GENERIC.has(lower) || SERVICE_ACCOUNTS.has(lower);
}
