import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { setup, clear, createMemoryThreatDb } from "./helpers.mjs";
import {
  buildHostIndicator,
  buildUrlIndicator,
  canonicalUrlExpression,
  getThreatDbHealth,
  upsertIndicators,
  recordFeedStatus,
} from "../src/threat-db.ts";

test("URL canonicalization aligns with Safe Browsing client hashing", () => {
  assert.deepEqual(
    canonicalUrlExpression(
      "https://EXAMPLE.ORG:443/a/../uploads/evil.exe?v=1#frag",
    ),
    { expr: "example.org/uploads/evil.exe?v=1", host: "example.org" },
  );
  assert.equal(canonicalUrlExpression("https://127.0.0.1/malware"), null);
  assert.equal(canonicalUrlExpression("ftp://example.org/file"), null);
});

test("D1 stores hashed indicators without user history and supports host and prefix lookups", async () => {
  const db = createMemoryThreatDb();
  const now = Date.now();
  const future = now + 3600_000;
  const expired = now - 1000;
  const urlEntry = await buildUrlIndicator(
    "http://cdn.example.org/payloads/dropper.bin?dl=1",
    "MALWARE",
    { expiresAtMs: future, firstSeenMs: now, lastSeenMs: now },
  );
  const expiredEntry = await buildUrlIndicator(
    "http://expired.example.org/old.exe",
    "MALWARE",
    { expiresAtMs: expired, firstSeenMs: expired, lastSeenMs: expired },
  );
  const hostEntry = await buildHostIndicator("badhost.org", "SOCIAL_ENGINEERING", {
    expiresAtMs: future,
    firstSeenMs: now,
    lastSeenMs: now,
  });
  assert(urlEntry && expiredEntry && hostEntry);
  const count = await upsertIndicators(
    db,
    "internal",
    [urlEntry, expiredEntry, hostEntry],
    now,
  );
  assert.equal(count, 2);

  // Verify no raw URL strings are stored in D1.
  const dump = JSON.stringify(
    db.rawDb.prepare("SELECT * FROM threat_indicators").all(),
  );
  assert(!dump.includes("cdn.example.org"));
  assert(!dump.includes("dropper.bin"));
  assert(!dump.includes("badhost.org"));

  const { run } = setup(clear, { THREAT_DB: db });

  // Subdomain inherits host-level block.
  const hostCheck = await run({ domain: "login.badhost.org" });
  assert.equal(hostCheck.data.verdict, "HIGH_RISK");
  assert.equal(hostCheck.data.action, "BLOCK");
  assert.equal(hostCheck.data.evidence.threatdb, "MATCH");
  assert(hostCheck.data.reasons.includes("THREAT_DB_INTERNAL"));

  // Host check on shared host with only a URL-level indicator does not falsely block the root domain.
  const sharedHost = await run({ domain: "cdn.example.org" });
  assert.equal(sharedHost.data.externalFeedsEnabled, false);
  assert.equal(sharedHost.data.evidence.threatdb, "NO_MATCH");
  assert.equal(sharedHost.data.action, "CONTINUE_CHECKS");

  // Full URL prefix lookup matches exact hashed URL indicator.
  const fullHash = createHash("sha256")
    .update("cdn.example.org/payloads/dropper.bin?dl=1")
    .digest("base64");
  const prefix = Buffer.from(fullHash, "base64")
    .subarray(0, 4)
    .toString("base64");
  const hashRes = await run(
    { prefixes: [prefix] },
    { path: "/v1/threat-hashes" },
  );
  assert.equal(hashRes.status, 200);
  assert.equal(hashRes.data.scope, "THREAT_DB_HASHES");
  assert.equal(hashRes.data.externalFeedsEnabled, false);
  assert.deepEqual(hashRes.data.matches, [
    { full: fullHash, threat: "MALWARE", source: "internal" },
  ]);

  const health = await getThreatDbHealth(db, now);
  assert.equal(health.configured, true);
  assert.equal(health.healthy, true);
  assert.equal(health.totalIndicators, 2);
  assert.equal(health.feeds[0].source, "internal");
  assert.equal(health.feeds[0].status, "ok");
});

test("D1 lookup failure fails closed (HOLD) rather than clearing", async () => {
  const brokenDb = {
    prepare: () => {
      throw new Error("DB_OUTAGE");
    },
    batch: async () => {
      throw new Error("DB_OUTAGE");
    },
  };
  const { run } = setup(clear, { THREAT_DB: brokenDb });
  const checkRes = await run({ domain: "example.org" });
  assert.equal(checkRes.data.action, "HOLD");
  assert.equal(checkRes.data.evidence.threatdb, "UNAVAILABLE");
  assert(checkRes.data.reasons.includes("THREAT_DB_UNAVAILABLE"));

  const hashRes = await run(
    { prefixes: ["AQIDBA=="] },
    { path: "/v1/threat-hashes" },
  );
  assert.equal(hashRes.status, 502);
  assert.equal(hashRes.data.error, "PROVIDER_UNAVAILABLE");

  await recordFeedStatus(createMemoryThreatDb(), "urlhaus", "error", "HTTP_500");
});
