import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createMemoryThreatDb, setup, clear } from "./helpers.mjs";
import { refreshUrlhaus } from "../src/feeds.ts";
import {
  buildHostIndicator,
  buildUrlIndicator,
  canonicalUrlExpression,
  lookupHostThreats,
  lookupThreatPrefixes,
  getThreatDbHealth,
  recordFeedStatus,
  upsertIndicators,
} from "../src/threat-db.ts";

const sql = [
  "migrations/0001_threat_feeds.sql",
  "migrations/0002_indicator_scope.sql",
  "migrations/0003_normalize_threats.sql",
  "rollback/0003_to_0002.sql",
].map((f) => readFileSync(new URL("../" + f, import.meta.url), "utf8"));
function apply(db, i) {
  const conn = db.rawDb;
  conn.exec("BEGIN");
  try {
    conn.exec(sql[i]);
    conn.exec("COMMIT");
  } catch (e) {
    conn.exec("ROLLBACK");
    throw e;
  }
  // A new binding models a fresh Worker after a manual migration.
  return { ...db };
}
const v2 = () => apply(apply(createMemoryThreatDb(), 0), 1);
const snapshot = (db) =>
  [
    "SELECT * FROM threat_indicators ORDER BY indicator_hash,source,indicator_type",
    "SELECT * FROM feed_runs ORDER BY source",
  ].map((s) => db.rawDb.prepare(s).all());
const now = 1800000000000;
const opts = { lastSeenMs: now, expiresAtMs: now + 60000 };
const sha = (s) => createHash("sha256").update(s, "utf8").digest();
const full = (s) => sha(s).toString("base64");
const prefix = (s) => sha(s).subarray(0, 4).toString("base64");

test("independent URLhaus vectors distinguish authority from paths, query, fragment and userinfo", async () => {
  for (const [url, host, expr] of [
    [
      "https://RAW.GitHubUsercontent.COM.:443/team/../repo/file?rev=2#x",
      "raw.githubusercontent.com",
      "raw.githubusercontent.com/repo/file?rev=2",
    ],
    [
      "https://raw.githubusercontent.com@other.example.org/a",
      "other.example.org",
      "other.example.org/a",
    ],
    [
      "http://%65xample.org:8080///a%252Fb/./?x=%2523",
      "example.org",
      "example.org/a/b/?x=%23",
    ],
    [
      "https://bücher.de/café",
      "xn--bcher-kva.de",
      "xn--bcher-kva.de/caf%C3%A9",
    ],
    [
      "https://sub..example.org/raw.githubusercontent.com",
      "sub.example.org",
      "sub.example.org/raw.githubusercontent.com",
    ],
    [
      "https://example.org/?host=raw.githubusercontent.com",
      "example.org",
      "example.org/?host=raw.githubusercontent.com",
    ],
  ]) {
    assert.deepEqual(canonicalUrlExpression(url), { host, expr });
    const item = await buildUrlIndicator(url, "MALWARE", opts);
    assert.equal(item.hostHash, full(host));
    assert.equal(item.indicatorHash, full(expr));
    assert.equal(item.sbPrefix, prefix(expr));
  }
  for (const bad of [
    "http://127.0.0.1/a",
    "https://[::1]/a",
    "file:///a",
    "https://localhost",
    "https://example.org\\@other.org",
    "invalid",
  ])
    assert.equal(canonicalUrlExpression(bad), null);
});
test("same-host skew survives actual URLhaus loader without host-wide blocking", async () => {
  const db = apply(v2(), 2);
  const urls = Array.from({ length: 500 }, (_, i) => ({
    url:
      "https://" +
      (i < 483 ? "raw.githubusercontent.com" : "cdn" + i + ".example.org") +
      "/repo/file" +
      i,
    url_status: "online",
    host: "disregarded.example.com",
  }));
  urls[499].url_status = "offline";
  urls[498].url = "http://192.0.2.1/x";
  urls[497].url = urls[0].url + "#duplicate";
  const result = await refreshUrlhaus(
    { THREAT_DB: db, ABUSECH_AUTH_KEY: "test" },
    async () => Response.json({ query_status: "ok", urls }),
    { nowMs: now },
  );
  assert.equal(result.count, 497);
  const rows = snapshot(db)[0];
  assert.equal(
    rows.filter((x) => x.host_hash === full("raw.githubusercontent.com"))
      .length,
    483,
  );
  assert.equal(new Set(rows.map((r) => r.host_hash)).size, 15);
  for (const row of rows)
    assert.equal(
      row.sb_prefix,
      Buffer.from(row.indicator_hash, "base64")
        .subarray(0, 4)
        .toString("base64"),
    );
  assert.equal(
    (await lookupHostThreats(db, "raw.githubusercontent.com", now)).status,
    "NO_MATCH",
  );
  assert(!JSON.stringify(rows).includes("githubusercontent"));
});
test("transactional v2 to v3 to v2 preserves scopes, sources, expiry and post-upgrade writes", async () => {
  let db = v2();
  const host = await buildHostIndicator("example.org", "MALWARE", opts);
  const root = await buildUrlIndicator(
    "https://example.org/",
    "SOCIAL_ENGINEERING",
    { ...opts, expiresAtMs: now + 120000 },
  );
  assert.equal(host.indicatorHash, root.indicatorHash);
  await upsertIndicators(db, "internal", [host, root], now);
  await upsertIndicators(db, "urlhaus", [root], now);
  await recordFeedStatus(db, "urlhaus", "error", "HTTP_503", now + 1);
  await recordFeedStatus(db, "openphish", "disabled", "NOT_ENABLED", now + 1);
  const before = snapshot(db);
  const probe = async () =>
    Promise.all([
      lookupHostThreats(db, "login.example.org", now),
      lookupThreatPrefixes(db, [host.sbPrefix], now),
      getThreatDbHealth(db, now),
    ]);
  const v2Results = await probe();
  db = apply(db, 2);
  assert.deepEqual(snapshot(db), before);
  assert.deepEqual(await probe(), v2Results);
  assert.equal(
    db.rawDb.prepare("SELECT count(*) n FROM threat_expressions").get().n,
    1,
  );
  assert.equal(
    (await lookupHostThreats(db, "example.org", now + 60000)).status,
    "NO_MATCH",
  );
  assert.equal(
    (await lookupThreatPrefixes(db, [host.sbPrefix], now + 60000)).matches
      .length,
    2,
  );
  await upsertIndicators(
    db,
    "internal",
    [{ ...root, confidence: 17, firstSeenMs: now + 2, lastSeenMs: now + 2 }],
    now + 60000,
  );
  assert.equal(
    snapshot(db)[0].find((r) => r.source === "internal").first_seen_ms,
    now,
  );
  assert.equal(
    snapshot(db)[0].find((r) => r.source === "internal").confidence,
    17,
  );
  const current = snapshot(db);
  db = apply(db, 3);
  assert.deepEqual(snapshot(db), current);
  assert.equal((await getThreatDbHealth(db, now + 60000)).totalIndicators, 2);
  db = apply(db, 2);
  await upsertIndicators(db, "internal", [], now + 120000);
  assert.equal(
    (await lookupThreatPrefixes(db, [host.sbPrefix], now + 119999)).matches
      .length,
    1,
  );
  await upsertIndicators(db, "urlhaus", [], now + 120000);
  for (const table of [
    "threat_hosts",
    "threat_expressions",
    "threat_observations",
  ])
    assert.equal(
      db.rawDb.prepare("SELECT count(*) n FROM " + table).get().n,
      0,
    );
  assert.deepEqual(db.rawDb.prepare("PRAGMA foreign_key_check").all(), []);
});
test("bad legacy data aborts migration without partial DDL or discarded rows", async () => {
  for (const corrupt of [
    "UPDATE threat_indicators SET sb_prefix='AAAAAA=='",
    "UPDATE threat_indicators SET confidence=101",
    "UPDATE threat_indicators SET host_hash='" +
      full("other.org") +
      "' WHERE source='internal'",
    "UPDATE feed_runs SET source=NULL WHERE source='urlhaus'",
    "UPDATE threat_indicators SET source='unknown' WHERE source='internal'",
  ]) {
    const db = v2();
    for (const s of ["internal", "urlhaus"])
      await upsertIndicators(
        db,
        s,
        [await buildUrlIndicator("https://example.org/path", "MALWARE", opts)],
        now,
      );
    db.rawDb.exec(corrupt);
    const before = snapshot(db);
    assert.throws(() => apply(db, 2));
    assert.deepEqual(snapshot(db), before);
    assert.equal(
      db.rawDb
        .prepare(
          "SELECT count(*) n FROM sqlite_schema WHERE name IN ('audit_guard','threat_hosts')",
        )
        .get().n,
      0,
    );
  }
});
test("normalized ingestion rejects digest remaps and invalid source in the same transaction", async () => {
  const db = apply(v2(), 2);
  const url = await buildUrlIndicator(
    "https://example.org/file",
    "MALWARE",
    opts,
  );
  await upsertIndicators(db, "urlhaus", [url], now);
  const before = snapshot(db);
  await assert.rejects(
    upsertIndicators(
      db,
      "internal",
      [{ ...url, hostHash: full("other.org") }],
      now,
    ),
  );
  await assert.rejects(upsertIndicators(db, "unknown", [url], now));
  assert.deepEqual(snapshot(db), before);
  assert.equal(
    db.rawDb.prepare("SELECT count(*) n FROM threat_hosts").get().n,
    1,
  );
});
test("normalized API preserves partial hits, fail-closed stale misses, and 1025 candidate limit", async () => {
  const db = apply(v2(), 2);
  const item = await buildHostIndicator("example.org", "MALWARE", {
    expiresAtMs: Date.now() + 3600000,
  });
  await upsertIndicators(db, "internal", [item]);
  const { run } = setup(clear, { THREAT_DB: db, ABUSECH_AUTH_KEY: "dummy" });
  const partial = await run(
    { prefixes: [item.sbPrefix] },
    { path: "/v1/threat-hashes" },
  );
  assert.equal(partial.status, 503);
  assert.equal(partial.data.ttlSeconds, 0);
  assert.deepEqual(partial.data.matches, [
    { full: item.indicatorHash, threat: "MALWARE", source: "internal" },
  ]);
  assert.equal((await run({ domain: "example.org" })).data.action, "BLOCK");
  assert.equal((await run({ domain: "other.org" })).data.action, "HOLD");
  const entries = Array.from({ length: 1025 }, (_, i) => {
    const digest = Buffer.alloc(32);
    digest.writeUInt32BE(i, 4);
    return {
      ...item,
      indicatorType: "url",
      indicatorHash: digest.toString("base64"),
      sbPrefix: "AAAAAA==",
    };
  });
  await upsertIndicators(db, "internal", entries);
  assert.equal(
    (await run({ prefixes: ["AAAAAA=="] }, { path: "/v1/threat-hashes" }))
      .status,
    502,
  );
});
