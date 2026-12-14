import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { setup, clear, createMemoryThreatDb } from "./helpers.mjs";
import { refreshThreatFeeds, refreshUrlhaus } from "../src/feeds.ts";
import { addInternalIndicator, getThreatDbHealth } from "../src/threat-db.ts";

test("URLhaus requires Auth-Key, enforces minimum interval, ingests active URLs, and matches hashed prefix", async () => {
  const db = createMemoryThreatDb();
  const disabled = await refreshUrlhaus({ THREAT_DB: db }, async () =>
    assert.fail("should not fetch without auth key"),
  );
  assert.equal(disabled.status, "disabled");

  let fetches = 0;
  const now = Date.now();
  const res = await refreshUrlhaus(
    { THREAT_DB: db, ABUSECH_AUTH_KEY: "abusech-key" },
    async (url, init) => {
      fetches++;
      assert.equal(
        url,
        "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/500/",
      );
      assert.equal(init.headers["Auth-Key"], "abusech-key");
      return Response.json({
        query_status: "ok",
        urls: [
          {
            id: "1",
            url: "http://evil-host.org/payloads/trojan.exe",
            url_status: "online",
            date_added: "2026-12-01 10:00:00 UTC",
            threat: "malware_download",
            tags: ["exe"],
          },
          {
            id: "2",
            url: "http://phish-host.org/login/verify",
            url_status: "online",
            date_added: "2026-12-01 10:05:00 UTC",
            threat: "malware_download",
            tags: ["phishing"],
          },
          {
            id: "3",
            url: "http://offline-host.org/old.bin",
            url_status: "offline",
            threat: "malware_download",
          },
          {
            id: "4",
            url: "http://192.0.2.1/ip-malware.exe",
            url_status: "online",
            threat: "malware_download",
          },
        ],
      });
    },
    { nowMs: now },
  );
  assert.equal(res.status, "ok");
  assert.equal(res.count, 2);
  assert.equal(fetches, 1);

  // Within 5-minute cooldown, refresh is skipped.
  const skipped = await refreshUrlhaus(
    { THREAT_DB: db, ABUSECH_AUTH_KEY: "abusech-key" },
    async () => assert.fail("cooldown should skip fetch"),
    { nowMs: now + 60_000 },
  );
  assert.equal(skipped.status, "skipped");

  // Exact full URL lookup via 4-byte SHA-256 prefix matches both URLhaus entries.
  const { run } = setup(clear, { THREAT_DB: db });
  for (const [expr, expectedThreat] of [
    ["evil-host.org/payloads/trojan.exe", "MALWARE"],
    ["phish-host.org/login/verify", "SOCIAL_ENGINEERING"],
  ]) {
    const full = createHash("sha256").update(expr).digest("base64");
    const prefix = Buffer.from(full, "base64")
      .subarray(0, 4)
      .toString("base64");
    const out = await run({ prefixes: [prefix] }, { path: "/v1/threat-hashes" });
    assert.equal(out.status, 200);
    assert.deepEqual(out.data.matches, [
      { full, threat: expectedThreat, source: "urlhaus" },
    ]);
  }
});

test("URLhaus HTTP error preserves previously stored indicators and records error status", async () => {
  const db = createMemoryThreatDb();
  const t0 = Date.now() - 600_000;
  await refreshUrlhaus(
    { THREAT_DB: db, ABUSECH_AUTH_KEY: "k" },
    async () =>
      Response.json({
        query_status: "ok",
        urls: [
          {
            url: "https://keep.example.org/malware.zip",
            url_status: "online",
            threat: "malware_download",
          },
        ],
      }),
    { nowMs: t0 },
  );
  const failed = await refreshUrlhaus(
    { THREAT_DB: db, ABUSECH_AUTH_KEY: "k" },
    async () => new Response("rate limited", { status: 429 }),
    { nowMs: t0 + 600_000 },
  );
  assert.equal(failed.status, "error");
  const full = createHash("sha256")
    .update("keep.example.org/malware.zip")
    .digest("base64");
  const prefix = Buffer.from(full, "base64").subarray(0, 4).toString("base64");
  const { run } = setup(clear, { THREAT_DB: db });
  const res = await run({ prefixes: [prefix] }, { path: "/v1/threat-hashes" });
  assert.equal(res.data.matches.length, 1);
  assert.equal(res.data.matches[0].source, "urlhaus");
});

test("ThreatFox, OpenPhish, PhishTank, and internal blocklist integrate into D1 lookups", async () => {
  const db = createMemoryThreatDb();
  const env = {
    THREAT_DB: db,
    ABUSECH_AUTH_KEY: "abusech-key",
    ENABLE_OPENPHISH: "true",
    ENABLE_PHISHTANK: "true",
    PHISHTANK_APP_KEY: "pt-app-key",
  };
  const results = await refreshThreatFeeds(env, async (url, init) => {
    if (url.includes("urlhaus-api.abuse.ch")) {
      return Response.json({ query_status: "ok", urls: [] });
    }
    if (url.includes("threatfox-api.abuse.ch")) {
      assert.equal(init.method, "POST");
      assert.equal(init.headers["Auth-Key"], "abusech-key");
      return Response.json({
        query_status: "ok",
        data: [
          {
            ioc: "c2-domain.org",
            ioc_type: "domain",
            threat_type: "botnet_cc",
            confidence_level: 90,
            first_seen: "2026-12-01 00:00:00 UTC",
          },
          {
            ioc: "https://low-conf.org/skip",
            ioc_type: "url",
            confidence_level: 20,
          },
        ],
      });
    }
    if (url === "https://openphish.com/feed.txt") {
      return new Response(
        "# comment\nhttps://openphish-target.org/signin?next=1\ninvalid-line\n",
      );
    }
    if (
      url ===
      "https://data.phishtank.com/data/pt-app-key/online-valid.json"
    ) {
      assert.match(init.headers["User-Agent"], /phishtank\/aegis/);
      return Response.json([
        {
          url: "https://verified-phish.org/account",
          verified: "yes",
          online: "yes",
        },
        {
          url: "https://unverified-phish.org/account",
          verified: "no",
          online: "yes",
        },
      ]);
    }
    throw new Error("unexpected URL: " + url);
  });
  assert.deepEqual(results, {
    urlhaus: { status: "ok", count: 0 },
    threatfox: { status: "ok", count: 1 },
    openphish: { status: "ok", count: 1 },
    phishtank: { status: "ok", count: 1 },
  });

  await addInternalIndicator(db, {
    url: "https://internal-finding.org/bad",
    threatType: "SOCIAL_ENGINEERING",
  });

  const { run } = setup(clear, { THREAT_DB: db });
  const c2Check = await run({ domain: "sub.c2-domain.org" });
  assert.equal(c2Check.data.action, "BLOCK");
  assert(c2Check.data.reasons.includes("THREAT_DB_THREATFOX"));

  for (const [expr, expectedSource] of [
    ["openphish-target.org/signin?next=1", "openphish"],
    ["verified-phish.org/account", "phishtank"],
    ["internal-finding.org/bad", "internal"],
  ]) {
    const full = createHash("sha256").update(expr).digest("base64");
    const prefix = Buffer.from(full, "base64")
      .subarray(0, 4)
      .toString("base64");
    const res = await run({ prefixes: [prefix] }, { path: "/v1/threat-hashes" });
    assert.equal(res.data.matches.length, 1);
    assert.equal(res.data.matches[0].source, expectedSource);
    assert.equal(res.data.matches[0].threat, "SOCIAL_ENGINEERING");
  }

  // Low confidence ThreatFox and unverified PhishTank entries are excluded.
  const skippedExpr = "unverified-phish.org/account";
  const skippedFull = createHash("sha256").update(skippedExpr).digest("base64");
  const skippedPrefix = Buffer.from(skippedFull, "base64")
    .subarray(0, 4)
    .toString("base64");
  const skippedRes = await run(
    { prefixes: [skippedPrefix] },
    { path: "/v1/threat-hashes" },
  );
  assert.equal(skippedRes.data.matches.length, 0);

  const health = await getThreatDbHealth(db);
  assert.equal(health.totalIndicators, 4);
  assert.equal(health.feeds.length, 5);
});
