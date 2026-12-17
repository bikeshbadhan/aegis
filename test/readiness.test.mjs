import assert from "node:assert/strict";
import { test } from "node:test";
import { refreshOpenPhish, refreshThreatFeeds } from "../src/feeds.ts";
import {
  addInternalIndicator,
  getThreatDbHealth,
  recordFeedStatus,
  sha256Base64,
  upsertIndicators,
} from "../src/threat-db.ts";
import { clear, createMemoryThreatDb, flagged, setup } from "./helpers.mjs";

const status = { method: "GET", path: "/v1/status" };
const lookup = { path: "/v1/threat-hashes" };
const query = { prefixes: ["AQIDBA=="] };
const host = { domain: "example.org" };
const hour = 3600_000;

test("liveness is independent of missing configuration and failed dependencies", async () => {
  const { run, calls } = setup(clear, {
    GOOGLE_API_KEY: undefined,
    THREAT_DB: {
      prepare() {
        throw Error("private detail");
      },
    },
    RADAR_TOKEN: "secret",
    PROVIDER_BUDGET: {
      idFromName() {
        throw Error("private detail");
      },
    },
  });
  const health = await run(null, { method: "GET", path: "/health" });
  assert.deepEqual(health.data, { status: "ok", version: 1 });
  const { data } = await run(null, status);
  assert.equal(data.status, "degraded");
  assert.deepEqual(data.issues, [
    "GOOGLE_NOT_CONFIGURED",
    "THREAT_DB_UNAVAILABLE",
    "RADAR_UNAVAILABLE",
    "BUDGET_UNAVAILABLE",
  ]);
  assert.equal(data.database.healthy, false);
  assert.equal(calls.length, 0);
  assert.doesNotMatch(JSON.stringify(data), /secret|private detail/);
});

test("missing and stale feed snapshots hold negative results while existing matches still block", async () => {
  const db = createMemoryThreatDb();
  const env = { THREAT_DB: db, ABUSECH_AUTH_KEY: "fake" };
  const { run } = setup(clear, env);
  for (const age of [null, 4 * hour]) {
    if (age) {
      for (const source of ["urlhaus", "threatfox"])
        await upsertIndicators(db, source, [], Date.now() - age);
    }
    const report = (await run(null, status)).data;
    assert.equal(report.status, "degraded");
    assert.deepEqual(report.issues, ["THREAT_FEEDS_UNAVAILABLE"]);
    assert.equal(report.database.coverage.length, 2);
    assert(report.database.coverage.every((feed) => !feed.fresh));
    const cold = (await run(host)).data;
    assert.equal(cold.action, "HOLD");
    assert.equal(cold.ttlSeconds, 0);
    assert.equal(cold.evidence.threatdb, "UNAVAILABLE");
    assert.equal(cold.feedIssue, age ? "STALE" : "PENDING");
    assert.deepEqual(cold.reasons, ["THREAT_DB_UNAVAILABLE"]);
    const res = await run(query, lookup);
    assert.equal(res.status, 503);
    assert.equal(res.data.ttlSeconds, 0);
    assert.equal(res.data.error, "THREAT_FEEDS_UNAVAILABLE");
    assert.equal(res.data.feedIssue, age ? "STALE" : "PENDING");
  }

  const googleMatch = await setup(() => flagged(host.domain), env).run(host);
  assert.equal(googleMatch.data.action, "BLOCK");
  assert.equal(googleMatch.data.ttlSeconds, 0);
  await addInternalIndicator(db, {
    host: "bad.example.org",
    threatType: "MALWARE",
  });
  assert.equal((await run({ domain: "bad.example.org" })).data.action, "BLOCK");
  const { full, prefix } = await sha256Base64("bad.example.org/");
  const partial = await run({ prefixes: [prefix] }, lookup);
  assert.equal(partial.status, 503);
  assert.equal(partial.data.matches[0].full, full);

  await refreshThreatFeeds(env, async (url) =>
    Response.json(
      url.includes("threatfox")
        ? { query_status: "no_result" }
        : { query_status: "ok", urls: [] },
    ),
  );
  assert.equal((await run(null, status)).data.status, "ok");
  assert.equal((await run(host)).data.action, "CONTINUE_CHECKS");
  assert.equal((await run(query, lookup)).status, 200);
});

test("failed first refresh reports a feed outage without exposing upstream details", async () => {
  const env = { THREAT_DB: createMemoryThreatDb(), ABUSECH_AUTH_KEY: "dummy" };
  await refreshThreatFeeds(
    env,
    async () => new Response("private", { status: 403 }),
  );
  const { run } = setup(clear, env);
  const cold = await run(host);
  const partial = await run(query, lookup);
  assert.equal(cold.data.feedIssue, "FAILED");
  assert.equal(partial.data.feedIssue, "FAILED");
  assert.equal(cold.data.action, "HOLD");
  assert.equal(partial.status, 503);
  assert.doesNotMatch(
    JSON.stringify([cold.data, partial.data]),
    /private|dummy|403/,
  );
});

test("URL-only outages spare host checks and last-good data has a bounded lifetime", async () => {
  const db = createMemoryThreatDb();
  const env = { THREAT_DB: db, ENABLE_OPENPHISH: "true" };
  const { run } = setup(clear, env);
  assert.equal((await run(host)).data.action, "CONTINUE_CHECKS");
  assert.equal((await run(query, lookup)).status, 503);
  const sync = await refreshOpenPhish(
    env,
    async () => new Response("https://example.org/path"),
    {
      nowMs: Date.now() - 9 * hour + 60_000,
    },
  );
  assert.equal(sync.status, "ok");
  for (const response of [
    new Response("<html>maintenance</html>"),
    new Response("https://example.org/path", { status: 206 }),
  ]) {
    const failed = await refreshOpenPhish(env, async () => response, {
      force: true,
    });
    assert.equal(failed.status, "error");
  }
  const report = (await run(null, status)).data;
  assert.deepEqual(report.issues, ["THREAT_FEED_REFRESH_FAILED"]);
  assert.equal(report.database.coverage[0].fresh, true);
  const res = await run(query, lookup);
  assert.equal(res.status, 200);
  assert(res.data.ttlSeconds > 0 && res.data.ttlSeconds <= 60);
});

test("host cache lifetime cannot cross the feed freshness deadline", async () => {
  const db = createMemoryThreatDb();
  const { run } = setup(clear, { THREAT_DB: db, ABUSECH_AUTH_KEY: "fake" });
  await upsertIndicators(db, "threatfox", [], Date.now() - 3 * hour + 60_000);
  await recordFeedStatus(db, "threatfox", "error", "HTTP_500");
  const result = (await run(host)).data;
  assert.equal(result.action, "CONTINUE_CHECKS");
  assert(result.ttlSeconds > 0 && result.ttlSeconds <= 60);
});

test("D1 cache lifetimes and status counts respect individual indicator expiry", async () => {
  const db = createMemoryThreatDb();
  const now = Date.now();
  await addInternalIndicator(
    db,
    { host: host.domain, threatType: "MALWARE", ttlSeconds: 60 },
    now,
  );
  const { run } = setup(clear, { THREAT_DB: db });
  const { prefix } = await sha256Base64(host.domain + "/");
  const block = (await run(host)).data;
  assert.equal(block.action, "BLOCK");
  assert(block.ttlSeconds > 0 && block.ttlSeconds <= 60);
  const candidates = (await run({ prefixes: [prefix] }, lookup)).data;
  assert.equal(candidates.matches.length, 1);
  assert(candidates.ttlSeconds > 0 && candidates.ttlSeconds <= 60);
  const later = await getThreatDbHealth(db, now + 60_000);
  assert.equal(later.totalIndicators, 0);
  assert.equal(later.feeds[0].indicatorCount, 0);
});

test("overfull D1 buckets fail instead of reporting a complete lookup", async () => {
  const db = createMemoryThreatDb();
  await getThreatDbHealth(db);
  db.rawDb
    .exec(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<1025)
      INSERT INTO threat_indicators SELECT i, 'AQIDBA==', 'url', 'hash', 'internal',
        'MALWARE', 100, 0, 0, 9999999999999 FROM n`);
  const res = await setup(clear, { THREAT_DB: db }).run(query, lookup);
  assert.equal(res.status, 502);
  assert.equal(res.data.error, "PROVIDER_UNAVAILABLE");
});

test("an independent Radar failure still allows feed sync", async () => {
  const db = createMemoryThreatDb();
  const { run } = setup(
    async (url) => {
      if (url.includes("/ranking/top")) throw Error("sensitive");
      return new Response("https://example.org/path");
    },
    {
      THREAT_DB: db,
      ENABLE_OPENPHISH: "true",
      RADAR_TOKEN: "fake",
      REPUTATION: {},
    },
  );
  const res = await run({ target: "all" }, { path: "/v1/refresh" });
  assert.equal(res.status, 503);
  assert.equal(res.data.radar, "error");
  assert.equal(res.data.feeds.openphish.status, "ok");
  assert(!JSON.stringify(res.data).includes("sensitive"));
  assert.equal((await getThreatDbHealth(db)).totalIndicators, 1);
});

test("concurrent schema setup shares one attempt and retries after a failed batch", async () => {
  const db = createMemoryThreatDb();
  const batch = db.batch;
  let attempts = 0;
  db.batch = async (statements) => {
    if (++attempts === 1) throw Error("temporary failure");
    return batch(statements);
  };
  const probe = () =>
    Promise.all([getThreatDbHealth(db), getThreatDbHealth(db)]);
  assert((await probe()).every((result) => !result.healthy));
  assert.equal(attempts, 1);
  assert((await probe()).every((result) => result.healthy));
  assert.equal(attempts, 2);
});

test("D1 upgrade preserves existing records and separates host blocks from root URL entries", async () => {
  const { readFileSync } = await import("node:fs");
  const { buildHostIndicator, buildUrlIndicator, lookupHostThreats } =
    await import("../src/threat-db.ts");
  const db = createMemoryThreatDb();
  const apply = (file) =>
    db.rawDb.exec(
      readFileSync(new URL("../migrations/" + file, import.meta.url), "utf8"),
    );
  apply("0001_threat_feeds.sql");
  assert.equal((await getThreatDbHealth(db)).healthy, false);
  assert.equal(
    (await setup(clear, { THREAT_DB: db }).run(host)).data.action,
    "HOLD",
  );
  const now = Date.now();
  const domain = "example.org";
  const block = await buildHostIndicator(domain, "MALWARE", {
    expiresAtMs: now + hour,
  });
  db.rawDb
    .prepare(
      `INSERT INTO threat_indicators VALUES (?, ?, 'host', ?, 'internal', 'MALWARE', 100, ?, ?, ?)`,
    )
    .run(
      block.indicatorHash,
      block.sbPrefix,
      block.hostHash,
      now,
      now,
      block.expiresAtMs,
    );
  apply("0002_indicator_scope.sql");
  assert.equal((await getThreatDbHealth(db)).totalIndicators, 1);
  const root = await buildUrlIndicator(
    "https://example.org/",
    "SOCIAL_ENGINEERING",
    { expiresAtMs: now + 2 * hour },
  );
  assert.equal(block.indicatorHash, root.indicatorHash);
  await upsertIndicators(db, "internal", [root], now);
  const inherited = await lookupHostThreats(db, "sub.example.org", now);
  assert.equal(inherited.status, "MATCH");
  assert.equal(inherited.threat, "MALWARE");
  assert.equal(inherited.expires, block.expiresAtMs);
  assert.equal(
    (await lookupHostThreats(db, "sub.example.org", now + hour)).status,
    "NO_MATCH",
  );
  assert.equal((await getThreatDbHealth(db, now + hour)).totalIndicators, 1);
  const fresh = createMemoryThreatDb();
  assert.equal(
    await upsertIndicators(fresh, "internal", [root, block], now),
    2,
  );
  assert.equal((await lookupHostThreats(fresh, domain, now)).status, "MATCH");
});
