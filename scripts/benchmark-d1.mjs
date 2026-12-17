// Local ephemeral Miniflare only. No account, production database, or network feeds.
import assert from "node:assert/strict";
import { localD1, migrate } from "../test/d1-local.mjs";
import {
  buildUrlIndicator,
  buildHostIndicator,
  upsertIndicators,
  lookupThreatPrefixes,
  lookupHostThreats,
  getThreatDbHealth,
  recordFeedStatus,
  ensureThreatSchema,
} from "../src/threat-db.ts";
import { refreshUrlhaus } from "../src/feeds.ts";
const now = 1800000000000,
  hour = 3600000;
const urlHost = (i) => "u" + i + ".example.org";
const host = (i) => (i < 16 ? urlHost(i + 2) : "h" + i + ".example.net");
const url = (i) =>
  "https://" +
  urlHost(i < 6402 ? 0 : i < 6550 ? 1 : 2 + ((i - 6550) % 52)) +
  "/item/" +
  i;
const range = (n) => Array.from({ length: n }, (_, i) => i);
const feeds = ["urlhaus", "threatfox"];
const opt = { lastSeenMs: now, expiresAtMs: now + 24 * hour };
const urls = await Promise.all(
  range(6625).map((i) =>
    buildUrlIndicator(url(i), "MALWARE", {
      ...opt,
      confidence: 95,
      expiresAtMs: i < 300 ? now + hour : opt.expiresAtMs,
    }),
  ),
);
const other = { lastSeenMs: now, expiresAtMs: now + 48 * hour, confidence: 80 };
const fox = await Promise.all([
  ...range(418).map((i) => buildHostIndicator(host(i), "MALWARE", other)),
  ...range(191).map((i) =>
    buildUrlIndicator(
      i < 31
        ? "https://" + host(i) + "/"
        : i < 47
          ? url(i === 31 ? 0 : i === 32 ? 6402 : 6550 + 16 + i - 33)
          : "https://x" + (i % 105) + ".example.com/path/" + i,
      "SOCIAL_ENGINEERING",
      other,
    ),
  ),
]);
function instrument(db) {
  let reads = 0,
    writes = 0,
    calls = 0,
    size = 0;
  const add = (r) => {
    reads += r.meta.rows_read;
    writes += r.meta.rows_written;
    size = r.meta.size_after;
    return r;
  };
  const wrap = (s) => ({
    stmt: s,
    bind: (...args) => wrap(s.bind(...args)),
    first: async () => {
      calls++;
      return add(await s.all()).results[0] ?? null;
    },
    all: async () => {
      calls++;
      return add(await s.all());
    },
    run: async () => {
      calls++;
      return add(await s.run());
    },
  });
  const binding = {
    prepare: (sql) => wrap(db.prepare(sql)),
    batch: async (ss) => {
      calls++;
      return (await db.batch(ss.map((s) => s.stmt))).map(add);
    },
  };
  const measure = async (fn, n = 1) => {
    reads = writes = calls = 0;
    const times = [];
    for (let i = 0; i < n; i++) {
      const t = performance.now();
      await fn(i);
      times.push(performance.now() - t);
    }
    times.sort((a, b) => a - b);
    const q = (p) => +times[Math.ceil(n * p) - 1].toFixed(3);
    return {
      n,
      medianMs: q(0.5),
      p95Ms: q(0.95),
      reads: reads / n,
      writes: writes / n,
      calls: calls / n,
      size,
    };
  };
  return { binding, measure };
}
async function run(version, db) {
  const stats = {};
  await migrate(db, 0);
  await migrate(db, 1);
  if (version === 3) await migrate(db, 2);
  const { binding: b, measure } = instrument(db);
  assert.equal(await ensureThreatSchema(b), version);
  stats.seed = await measure(async () => {
    assert.equal(await upsertIndicators(b, "urlhaus", urls, now), 6625);
    assert.equal(await upsertIndicators(b, "threatfox", fox, now), 609);
    for (const name of ["openphish", "phishtank"])
      await recordFeedStatus(b, name, "disabled", "NOT_ENABLED", now);
  });
  const inventory = await db
    .prepare(
      "SELECT count(*) n,count(distinct host_hash) hosts,count(distinct indicator_hash) expr,count(distinct indicator_type||indicator_hash) scoped FROM threat_indicators",
    )
    .first();
  assert.deepEqual(inventory, {
    n: 7234,
    hosts: 561,
    expr: 7187,
    scoped: 7218,
  });
  const cases = {
    hostHit: async (i) =>
      assert.equal(
        (await lookupHostThreats(b, "sub." + host(30 + (i % 100)), now, feeds))
          .status,
        "MATCH",
      ),
    sharedHostMiss: async () =>
      assert.equal(
        (await lookupHostThreats(b, urlHost(0), now, feeds)).status,
        "NO_MATCH",
      ),
    prefixHit: async (i) =>
      assert.equal(
        (await lookupThreatPrefixes(b, [urls[300 + i].sbPrefix], now, feeds))
          .matches.length,
        1,
      ),
    prefixMiss: async () =>
      assert.equal(
        (await lookupThreatPrefixes(b, ["AAAAAA=="], now, feeds)).matches
          .length,
        0,
      ),
    prefix30: async (i) =>
      assert.equal(
        (
          await lookupThreatPrefixes(
            b,
            urls.slice(300 + i, 330 + i).map((e) => e.sbPrefix),
            now,
            feeds,
          )
        ).matches.length,
        30,
      ),
    health: async () =>
      assert.equal((await getThreatDbHealth(b, now)).totalIndicators, 7234),
  };
  for (const [name, fn] of Object.entries(cases)) {
    await measure(fn, 5);
    stats[name] = await measure(fn, 60);
  }
  // Exercise the actual loader with a local stub, including parsing, hashing and pruning.
  const ingest = async (newCount, clock) => {
    const payload = {
      query_status: "ok",
      urls: range(500).map((i) => ({
        url: url(i < newCount ? 6625 + i : 300 + i),
        url_status: "online",
      })),
    };
    const res = await refreshUrlhaus(
      { THREAT_DB: b, ABUSECH_AUTH_KEY: "synthetic" },
      async () => Response.json(payload),
      { force: true, nowMs: clock },
    );
    assert.deepEqual(res, { status: "ok", count: 6625 });
  };
  stats.repeat500 = await measure((i) => ingest(0, now + 60000 * (i + 1)), 7);
  stats.churn500 = await measure(() => ingest(300, now + hour));
  stats.foxRefresh = await measure(async (i) => {
    const t = now + 60000 * (i + 1);
    await upsertIndicators(
      b,
      "threatfox",
      fox
        .slice(0, 150)
        .map((e) => ({ ...e, lastSeenMs: t, expiresAtMs: t + 48 * hour })),
      t,
    );
  }, 5);
  stats.disabled = await measure(async () => {
    for (const name of ["openphish", "phishtank"])
      await recordFeedStatus(b, name, "disabled", "NOT_ENABLED", now + hour);
  });
  const snapshot = async () =>
    await db
      .prepare(
        "SELECT * FROM threat_indicators ORDER BY indicator_hash,source,indicator_type",
      )
      .raw();
  const before = await snapshot();
  if (version === 2) {
    for (const [name, id] of [
      ["upgrade", 2],
      ["rollback", 3],
    ]) {
      const t = performance.now();
      const results = await migrate(db, id);
      stats[name] = {
        ms: +(performance.now() - t).toFixed(2),
        reads: results.reduce((n, r) => n + r.meta.rows_read, 0),
        writes: results.reduce((n, r) => n + r.meta.rows_written, 0),
        peakReported: Math.max(...results.map((r) => r.meta.size_after)),
        size: results.at(-1).meta.size_after,
      };
      assert.deepEqual(await snapshot(), before);
      assert.equal(
        (await db.prepare("PRAGMA foreign_key_check").all()).results.length,
        0,
      );
      assert.equal(
        (await db.prepare("PRAGMA quick_check").first()).quick_check,
        "ok",
      );
    }
  }
  // Separate stress sample on a fresh binding after the round trip.
  const stress = instrument(db);
  assert.equal(await ensureThreatSchema(stress.binding), version);
  stats.novel500 = await stress.measure(async () => {
    const payload = {
      query_status: "ok",
      urls: range(500).map((i) => ({
        url: "https://new" + i + ".example.org/new",
        url_status: "online",
      })),
    };
    const result = await refreshUrlhaus(
      { THREAT_DB: stress.binding, ABUSECH_AUTH_KEY: "synthetic" },
      async () => Response.json(payload),
      { force: true, nowMs: now + hour * 2 },
    );
    assert.deepEqual(result, { status: "ok", count: 7125 });
  });
  return { inventory, stats, before };
}
const report = { node: process.version };
let previous;
for (const v of process.argv.includes("--reverse") ? [3, 2] : [2, 3]) {
  await localD1(async (db) => {
    const { inventory, stats, before } = await run(v, db);
    if (previous) assert.deepEqual(previous, before);
    previous = before;
    report.inventory = inventory;
    report["v" + v] = stats;
  });
}
console.log(JSON.stringify(report, null, 2));
