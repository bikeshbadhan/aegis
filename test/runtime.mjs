import { Miniflare, Response, convertV4MiniflareOptions } from "miniflare";
import assert from "node:assert/strict";
import { sessionFixture } from "./session.mjs";
import { randomBytes } from "node:crypto";
import { migrate as applyLocalMigration } from "./d1-local.mjs";
const {bindings,token:makeToken} = sessionFixture();
const token = makeToken();
const calls = [];
const mf = new Miniflare(
  convertV4MiniflareOptions({
    host: "127.0.0.1",
    port: 0,
    workers: [
      {
        name: "aegis",
        modules: true,
        scriptPath: ".cloudflare/output/v1/workers/default/bundle/index.js",
        compatibilityDate: "2026-12-01",
        ratelimits: {
          LIMITER: { namespace_id: "50501", simple: { limit: 16, period: 60 } },
        },
        kvNamespaces: ["REPUTATION"],
        d1Databases: ["THREAT_DB"],
        durableObjects: {
          PROVIDER_BUDGET: { className: "ProviderBudget", useSQLite: true },
        },
        bindings: {
          ...bindings,
          GOOGLE_API_KEY: "test",
          ENABLE_GOOGLE_KV: "false",
          CACHE_SECRET: randomBytes(32).toString("hex"),
          BITLY_TOKEN: "test",
          RADAR_TOKEN: "test",
          ABUSECH_AUTH_KEY: "test",
          INTEL_TOKEN: "test",
          INTEL_ACCOUNT_ID: "a".repeat(32),
          INTEL_MONTHLY_LIMIT: "2",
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
          if (host === "urlhaus-api.abuse.ch")
            return Response.json({
              query_status: "ok",
              urls: [
                {
                  url: "https://malware.example.org/dropper.bin",
                  url_status: "online",
                  threat: "malware_download",
                },
              ],
            });
          if (host === "threatfox-api.abuse.ch")
            return Response.json({ query_status: "no_result" });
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
            if (u.pathname.endsWith("/intel/url"))
              return Response.json({
                success: true,
                result: {
                  hostname: "example.org",
                  full_url: u.searchParams.get("url"),
                  risk_type: [{ name: "Phishing" }],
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
  const db = await mf.getD1Database("THREAT_DB", "aegis");
  await applyLocalMigration(db, 0);
  const oldSchema = await mf.dispatchFetch("https://worker.example/v1/status", {
    headers: { Authorization: "Bearer " + token },
  });
  assert.equal((await oldSchema.json()).database.healthy, false);
  const result = await check({ bitlyCode: "Demo", userInitiated: true });
  assert.equal(result.action, "HOLD", JSON.stringify(result));
  assert.equal(result.evidence.threatdb, "UNAVAILABLE");
  assert.equal(result.ttlSeconds, 0);
  assert.equal(result.domain, "example.org");
  assert(!JSON.stringify(result).includes("sensitive"));
  await applyLocalMigration(db, 1);
  await applyLocalMigration(db, 2);
  const cold = await check({ domain: "example.org" });
  assert.equal(cold.action, "HOLD");
  assert.equal(cold.ttlSeconds, 0);
  assert.equal(cold.feedIssue, "PENDING");
  assert.equal((await db.prepare("SELECT COUNT(*) AS n FROM feed_runs").first()).n,0);
  assert(!calls.some(host=>host.endsWith(".abuse.ch")));
  const manual = await check({target:"feeds"}, "/v1/refresh");
  assert.equal(manual.feeds.urlhaus.status,"ok");
  assert.equal(manual.feeds.threatfox.status,"ok");
  assert.equal(manual.radar,null);
  assert.equal((await check({domain: "example.org"})).verdict, "LOW_RISK");
  assert.deepEqual(calls.slice().sort(), ["api-ssl.bitly.com", "safebrowsing.googleapis.com", "threatfox-api.abuse.ch", "urlhaus-api.abuse.ch"]);
  const store = await mf.getKVNamespace("REPUTATION", "aegis");
  const keys = (await store.list()).keys;
  assert.equal(keys.length, 0, "host checks should leave KV untouched");
  assert.equal((await check({target:"radar"}, "/v1/refresh")).radar,"ok");
  assert.equal(calls.filter((host) => host.endsWith(".abuse.ch")).length, 2);
  const warmed = await check({ domain: "example.org" });
  assert.equal(warmed.verdict, "LOW_RISK");
  assert.equal(warmed.evidence.radar, "UNLISTED");
  assert(
    (await store.get("radar:popular:v2", "json")).domains.includes("demo1.org"),
  );
  const { createHash } = await import("node:crypto");
  const malwareFull = createHash("sha256")
    .update("malware.example.org/dropper.bin")
    .digest("base64");
  const malwarePrefix = Buffer.from(malwareFull, "base64")
    .subarray(0, 4)
    .toString("base64");
  const d1Match = await check(
    { prefixes: [malwarePrefix] },
    "/v1/threat-hashes",
  );
  assert.equal(d1Match.matches.length, 1);
  assert.equal(d1Match.matches[0].source, "urlhaus");

  const urlIntelRes = await check(
    {
      url: "https://example.org/uploads/malicious-file",
      userInitiated: true,
      sendFullUrl: true,
    },
    "/v1/url-intel",
  );
  assert.equal(urlIntelRes.action, "BLOCK");
  assert.equal(urlIntelRes.evidence.urlIntel, "PHISHING");

  const suspects = await Promise.all(
    ["paypa1.com", "g00gle.com"].map((domain) => check({ domain })),
  );
  assert.deepEqual(suspects.map((s) => s.evidence.intel).sort(), [
    "LIMIT_REACHED",
    "PHISHING",
  ]);
  const statusRes = await mf.dispatchFetch("https://worker.example/v1/status", {
    method: "GET",
    headers: { Authorization: "Bearer " + token },
  });
  const statusData = await statusRes.json();
  assert.equal(statusRes.status, 200);
  assert.equal(statusData.status, "ok");
  assert.deepEqual(statusData.issues, []);
  assert.equal(statusData.database.coverage.length, 2);
  assert.equal(statusData.database.healthy, true);
  assert.equal(statusData.database.totalIndicators, 1);
  assert.equal(statusData.quotas.intel.used, 2);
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
    "PASS • Workers runtime, D1 feeds, URL Intel, Radar KV, atomic budgets, public scan, /v1/status, privacy",
  );
} finally {
  await mf.dispose();
}
