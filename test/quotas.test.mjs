import { test } from "node:test";
import assert from "node:assert/strict";
import { createWorker } from "../src/index.ts";
import { refreshRadar } from "../src/cloudflare.ts";
import { setup, clear } from "./helpers.mjs";

test("a day of disabled feed schedules makes zero D1 calls, and only Radar writes KV", async () => {
  let queries = 0;
  const writes = [];
  const env = {
    THREAT_DB: {
      prepare() {
        queries++;
        throw Error("unexpected D1 call");
      },
      batch() {
        queries++;
        throw Error("unexpected D1 batch");
      },
    },
    RADAR_TOKEN: "test",
    REPUTATION: { put: async (key) => writes.push(key) },
  };
  const worker = createWorker(async () => radarResponse());
  for (let i = 0; i < 24; i++)
    await worker.scheduled({ cron: "7 * * * *" }, env, {});
  await worker.scheduled({ cron: "17 3 * * *" }, env, {});
  assert.equal(queries, 0);
  assert.deepEqual(writes, ["radar:popular:v2"]);
});

function radarResponse() {
  return Response.json({
    success: true,
    result: {
      top_0: Array.from({ length: 10 }, (_, i) => ({
        domain: "test" + i + ".org",
      })),
    },
  });
}

test("cold Google prefixes skip KV, Radar reuses its snapshot and refresh invalidates it", async () => {
  const reads = [],
    writes = [];
  let snapshot = null;
  const env = {
    CACHE_SECRET: "a".repeat(32),
    RADAR_TOKEN: "test",
    REPUTATION: {
      get: async (key) => {
        reads.push(key);
        return snapshot;
      },
      put: async (key, value) => {
        writes.push(key);
        snapshot = JSON.parse(value);
      },
    },
  };
  const { run } = setup(clear, env);
  for (let i = 0; i < 10; i++) {
    const result = await run({ domain: "a.b.c.d.test" + i + ".org" });
    assert.equal(result.data.evidence.radar, "UNAVAILABLE");
  }
  assert.deepEqual(reads, ["radar:popular:v2"]);
  assert.deepEqual(writes, []);
  await refreshRadar(env, async () => radarResponse());
  for (let i = 0; i < 10; i++) {
    const result = await run({ domain: "test" + i + ".org" });
    assert.equal(result.data.evidence.radar, "LISTED");
  }
  assert.deepEqual(reads, ["radar:popular:v2", "radar:popular:v2"]);
  assert.deepEqual(writes, ["radar:popular:v2"]);
});
