// First deployment or deliberate refresh of the hosted prototype's secrets.
// Use plain wrangler deploy for code-only updates.
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { createPublicKey, randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseEnv } from "node:util";
import { spawnSync } from "node:child_process";

const settings = parseEnv(readFileSync(".dev.vars", "utf8"));
const issuer = "https://next-pug-3354.clerk.accounts.dev";
const response = await fetch(issuer + "/.well-known/jwks.json", {
  redirect: "error",
  signal: AbortSignal.timeout(12000),
});
if (!response.ok) throw Error("Clerk public key lookup failed");
const { keys } = await response.json();
const pem = settings.CLERK_JWT_KEY?.replaceAll("\\n", "\n").trim();
if (
  !pem ||
  !keys.some(
    (jwk) =>
      jwk.kty === "RSA" &&
      createPublicKey({ key: jwk, format: "jwk" }).equals(createPublicKey(pem)),
  )
)
  throw Error("CLERK_JWT_KEY does not match the AEGIS Clerk instance");
if (!settings.GOOGLE_API_KEY?.trim()) throw Error("Missing GOOGLE_API_KEY");
console.log(
  "Verified the configured Clerk JWT key against the AEGIS instance.",
);
if (process.argv[2] === "--check") process.exit(0);
if (process.argv[2] !== "--publish") throw Error("Use --check or --publish");

// No local team token, debugging flags, Clerk secret key, or public scanner.
const secrets = {
  CLERK_JWT_KEY: pem,
  CACHE_SECRET: randomBytes(32).toString("hex"),
  GOOGLE_API_KEY: settings.GOOGLE_API_KEY,
};
for (const key of [
  "CLERK_ADMIN_IDS",
  "BITLY_TOKEN",
  "RADAR_TOKEN",
  "INTEL_ACCOUNT_ID",
  "INTEL_TOKEN",
]) {
  if (settings[key]?.trim()) secrets[key] = settings[key].trim();
}
const folder = mkdtempSync(join(tmpdir(), "aegis-deploy-"));
try {
  const file = join(folder, "bindings.json");
  writeFileSync(file, JSON.stringify(secrets), { mode: 0o600, flag: "wx" });
  const result = spawnSync(
    "node_modules/.bin/wrangler",
    ["deploy", "--secrets-file", file],
    { stdio: "inherit" },
  );
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
} finally {
  rmSync(folder, { recursive: true, force: true });
}
