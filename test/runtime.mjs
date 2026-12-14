import { Miniflare, Response, convertV4MiniflareOptions } from "miniflare";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
const token = randomBytes(32).toString("hex");
const calls = [];
const mf = new Miniflare(
  convertV4MiniflareOptions({
    host: "127.0.0.1",
    port: 0,
    workers: [
      {
        name: "aegis",
        modules: true,
        scriptPath: "dist/index.js",
        compatibilityDate: "2026-12-01",
        ratelimits: {
          LIMITER: { namespace_id: "50501", simple: { limit: 8, period: 60 } },
        },
        kvNamespaces: ["REPUTATION"],
        durableObjects: {
          PROVIDER_BUDGET: { className: "ProviderBudget", useSQLite: true },
        },
        bindings: {
          AEGIS_TOKEN: token,
          GOOGLE_API_KEY: "test",
          CACHE_SECRET: token,
          BITLY_TOKEN: "test",
          RADAR_TOKEN: "test",
          INTEL_TOKEN: "test",
          INTEL_ACCOUNT_ID: "a".repeat(32),
          INTEL_MONTHLY_LIMIT: "1",
          SCANNER_TOKEN: "test",
          SCANNER_ACCOUNT_ID: "a".repeat(32),
          SCAN_MONTHLY_LIMIT: "1",
        },
        outboundService: async (req) => {
          const host = new URL(req.url).hostname;
          calls.push(host);
          if (host === "api-ssl.bitly.com")
            return Response.json({
              long_url: "https://example.org/reset?token=sensitive",
            });
          if (host === "safebrowsing.googleapis.com")
            return Response.json({ cacheDuration: "300s" });
          if (host === "api.cloudflare.com") {
            const u = new URL(req.url);
            if (u.pathname.endsWith("/ranking/top"))
              return Response.json({
                success: true,
                result: {
                  top_0: Array.from({ length: 10 }, (_, i) => ({
                    domain: "demo" + i + ".org",
                  })),
                },
              });
            if (u.pathname.endsWith("/intel/domain"))
              return Response.json({
                success: true,
                result: {
                  domain: u.searchParams.get("domain"),
                  risk_types: [{ name: "Phishing" }],
                },
              });
            if (u.pathname.endsWith("/v2/scan"))
              return Response.json({
                uuid: "00000000-0000-4000-8000-000000000000",
              });
          }
          return new Response(null, { status: 403 });
        },
      },
    ],
  }),
);
const check = async (data, path = "/v1/check") => {
  const res = await mf.dispatchFetch("https://worker.example" + path, {
    method: "POST",
    headers: {
      Authorization: "Bearer " + token,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(data),
  });
  return res.json();
};
try {
  assert.equal(
    (await mf.dispatchFetch("https://worker.example/health")).status,
    200,
  );
  const result = await check({ bitlyCode: "Demo", userInitiated: true });
  assert.equal(result.verdict, "LOW_RISK", JSON.stringify(result));
  assert.equal(result.ttlSeconds, 0);
  assert.equal(result.domain, "example.org");
  assert(!JSON.stringify(result).includes("sensitive"));
  assert.equal((await check({ domain: "example.org" })).verdict, "LOW_RISK");
  assert.deepEqual(calls, ["api-ssl.bitly.com", "safebrowsing.googleapis.com"]);
  const store = await mf.getKVNamespace("REPUTATION", "aegis");
  const keys = (await store.list()).keys;
  assert.equal(keys.length, 1);
  assert.match(keys[0].name, /^v1:[a-f0-9]{64}$/);
  const worker = await mf.getWorker("aegis");
  await worker.scheduled({ cron: "17 3 * * *" });
  assert(
    (await store.get("radar:popular:v2", "json")).domains.includes("demo1.org"),
  );
  const suspects = await Promise.all(
    ["paypa1.com", "g00gle.com"].map((domain) => check({ domain })),
  );
  assert.deepEqual(suspects.map((s) => s.evidence.intel).sort(), [
    "LIMIT_REACHED",
    "PHISHING",
  ]);
  const scan = {
    domain: "example.org",
    userInitiated: true,
    publishPublicly: true,
  };
  const submitted = await check(scan, "/v1/public-scan");
  assert.equal(submitted.status, "PENDING", JSON.stringify(submitted));
  assert.equal(
    (await check(scan, "/v1/public-scan")).error,
    "SCAN_BUDGET_UNAVAILABLE",
  );
  assert.equal((await check({ domain: "localhost" })).error, "INVALID_INPUT");
  assert.equal((await check({ domain: "bit.ly" })).action, "HOLD");
  assert.equal((await check({ domain: "example.org" })).error, "RATE_LIMITED");
  console.log(
    "PASS • Workers runtime, simulated upstreams, scheduled Radar, KV, atomic budgets, public scan, privacy",
  );
} finally {
  await mf.dispose();
}
