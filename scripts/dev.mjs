import { readFileSync } from "node:fs";
import { parseEnv } from "node:util";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";

const secrets = parseEnv(readFileSync(".dev.vars", "utf8"));
const bindings = {};
for (const name of [
  "AEGIS_TOKEN",
  "GOOGLE_API_KEY",
  "BITLY_TOKEN",
  "CACHE_SECRET",
  "ENABLE_DNS",
  "RADAR_TOKEN",
  "INTEL_ACCOUNT_ID",
  "INTEL_TOKEN",
  "INTEL_MONTHLY_LIMIT",
  "SCANNER_TOKEN",
  "SCANNER_ACCOUNT_ID",
  "SCAN_MONTHLY_LIMIT",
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
    durableObjects: {
      PROVIDER_BUDGET: { className: "ProviderBudget", useSQLite: true },
    },
  }),
);
await mf.ready;
if (bindings.RADAR_TOKEN) {
  const worker = await mf.getWorker();
  await worker
    .scheduled({ cron: "17 3 * * *" })
    .catch(() => console.warn("Radar refresh unavailable."));
}
console.log(
  "AEGIS ready at http://127.0.0.1:8787. Press Ctrl+C to stop. Restart after edits.",
);
for (const event of ["SIGTERM", "SIGINT"])
  process.once(event, async () => {
    await mf.dispose();
    process.exit(0);
  });
