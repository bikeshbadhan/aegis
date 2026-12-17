import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { parseEnv } from "node:util";
import { fileURLToPath } from "node:url";
import configFile from "../cloudflare.config.ts";

const root = fileURLToPath(new URL("../", import.meta.url));
// Only bindings used as secrets by the hosted AEGIS Worker are eligible.
const allowed = new Set([
  "ABUSECH_AUTH_KEY",
  "BITLY_TOKEN",
  "CACHE_SECRET",
  "CLERK_ADMIN_IDS",
  "CLERK_AUTHORIZED_PARTY",
  "CLERK_JWT_KEY",
  "GOOGLE_API_KEY",
  "INTEL_ACCOUNT_ID",
  "INTEL_TOKEN",
  "PHISHTANK_APP_KEY",
  "RADAR_TOKEN",
  "SCANNER_ACCOUNT_ID",
  "SCANNER_TOKEN",
]);

function cfSecrets(name, operation, input) {
  if (!["list", "bulk"].includes(operation))
    throw Error("Invalid secret operation");
  const args =
    operation === "list"
      ? [
          "node_modules/cf/bin/cf",
          "workers",
          "secrets",
          "list",
          "--worker",
          name,
        ]
      : ["scripts/cf-bulk.mjs", name, "--apply"];
  const result = spawnSync(process.execPath, args, {
    cwd: root,
    input,
    encoding: "utf8",
    env: { ...process.env, CF_QUIET: "1" },
  });
  // Never echo subprocess output, which can contain input or provider details.
  if (result.error || result.status !== 0)
    throw Error(
      `cf workers secrets ${operation} failed. Check your cf login, account and binding names.`,
    );
  return result.stdout;
}

function listSecrets(output) {
  let entries;
  try {
    entries = JSON.parse(output);
  } catch {
    throw Error("Could not parse the remote secret list.");
  }
  if (
    !Array.isArray(entries) ||
    entries.some((item) => typeof item?.name !== "string" || !item.name)
  )
    throw Error("Unexpected remote secret list.");
  return new Set(entries.map(({ name }) => name));
}

export function syncMissing(
  config,
  contents,
  apply,
  run = cfSecrets,
  log = console.log,
) {
  const { name, vars = {} } = config;
  if (!name) throw Error("Missing Worker name in cloudflare.config.ts.");
  const local = parseEnv(contents);
  const existing = listSecrets(run(name, "list"));
  const missing = {};
  for (const [key, value] of Object.entries(local)) {
    if (!allowed.has(key) || Object.hasOwn(vars, key)) continue;
    if (existing.has(key)) {
      log(`Already present: ${key}`);
      continue;
    }
    if (!value.trim() || value.trim() === "...") {
      log(`Skipped empty or placeholder value: ${key}`);
      continue;
    }
    missing[key] = value;
  }
  const keys = Object.keys(missing);
  if (!keys.length) return log(`${name}: no missing secrets to upload.`);
  log(`${name} missing: ${keys.join(", ")}`);
  if (!apply)
    return log(
      "Preview only. Run npm run secrets:missing -- --apply to upload.",
    );

  // Cloudflare bulk-edit is an upsert. Send only the names absent from this run's list.
  run(name, "bulk", JSON.stringify(missing));
  const after = listSecrets(run(name, "list"));
  const absent = keys.filter((key) => !after.has(key));
  if (absent.length)
    throw Error(`Still missing after upload: ${absent.join(", ")}`);
  log(`Verified ${keys.length} new secret name(s) on ${name}.`);
}

if (import.meta.main) {
  try {
    const args = process.argv.slice(2);
    if (args.length > 1 || (args.length && args[0] !== "--apply"))
      throw Error("Usage: npm run secrets:missing [-- --apply]");
    const { name, env } = configFile.worker;
    const vars = Object.fromEntries(
      Object.entries(env).filter(([, binding]) => binding.type !== "secret"),
    );
    const config = { name, vars };
    const contents = readFileSync(root + ".worker-secrets", "utf8");
    syncMissing(config, contents, args[0] === "--apply");
  } catch (error) {
    console.error(
      error.code === "ENOENT"
        ? "Check that cloudflare.config.ts and .worker-secrets exist in the project root."
        : error.message,
    );
    process.exitCode = 1;
  }
}
