import { readFileSync } from "node:fs";
import { parseEnv } from "node:util";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";

const secrets = parseEnv(readFileSync(".dev.vars", "utf8"));
const bindings = { AUTH_MODE: "local" };
for (const name of [
  "AEGIS_TOKEN",
  "GOOGLE_API_KEY",
  "BITLY_TOKEN",
  "CACHE_SECRET",
  "ENABLE_GOOGLE_KV",
  "ENABLE_DNS",
  "RADAR_TOKEN",
  "INTEL_ACCOUNT_ID",
  "INTEL_TOKEN",
  "INTEL_MONTHLY_LIMIT",
  "SCANNER_TOKEN",
  "SCANNER_ACCOUNT_ID",
  "SCAN_MONTHLY_LIMIT",
  "ABUSECH_AUTH_KEY",
  "ENABLE_OPENPHISH",
  "OPENPHISH_FEED_URL",
  "ENABLE_PHISHTANK",
  "PHISHTANK_APP_KEY",
  "PHISHTANK_FEED_URL",
]) {
  if (secrets[name]) bindings[name] = secrets[name];
}
if (!bindings.AEGIS_TOKEN || bindings.AEGIS_TOKEN.length < 32)
  throw Error(
    "Run npm run setup or set AEGIS_TOKEN in .dev.vars (32+ characters).",
  );
const mf = new Miniflare(
  convertV4MiniflareOptions({
    modules: true,
    scriptPath: "dist/index.js",
    compatibilityDate: "2026-12-01",
    host: "127.0.0.1",
    port: 8787,
    bindings,
    ratelimits: {
      LIMITER: { namespace_id: "50501", simple: { limit: 30, period: 60 } },
    },
    kvNamespaces: ["REPUTATION"],
    d1Databases: ["THREAT_DB"],
    durableObjects: {
      PROVIDER_BUDGET: { className: "ProviderBudget", useSQLite: true },
    },
  }),
);
await mf.ready;
if (
  bindings.RADAR_TOKEN ||
  bindings.ABUSECH_AUTH_KEY ||
  bindings.ENABLE_OPENPHISH === "true" ||
  bindings.PHISHTANK_APP_KEY ||
  bindings.ENABLE_PHISHTANK === "true"
) {
  const worker = await mf.getWorker();
  await worker
    .scheduled({ cron: "17 3 * * *" })
    .catch(() => console.warn("Scheduled refresh unavailable."));
}
console.log(
  "AEGIS ready at http://127.0.0.1:8787. Press Ctrl+C to stop. Restart after edits.",
);
for (const event of ["SIGTERM", "SIGINT"])
  process.once(event, async () => {
    await mf.dispose();
    process.exit(0);
  });
