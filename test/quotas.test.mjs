import { test } from "node:test";
import assert from "node:assert/strict";
import { createWorker } from "../src/index.ts";
import { refreshRadar } from "../src/cloudflare.ts";
import { setup, clear } from "./helpers.mjs";

import { sessionFixture } from "./session.mjs";
import { createMemoryThreatDb } from "./helpers.mjs";
import config from "../cloudflare.config.ts";

test("no schedule or ordinary lookup can refresh feeds or Radar", async () => {
  assert.deepEqual(config.worker.triggers, []);
  assert.equal(createWorker(assert.fail).scheduled, undefined);
  const { bindings, token } = sessionFixture();
  const db = createMemoryThreatDb();
  let starts = 0;
  const { run, calls } = setup(clear, {
    ...bindings,
    THREAT_DB: db,
    ABUSECH_AUTH_KEY: "test",
    RADAR_TOKEN: "test",
    REPUTATION: {
      get: async () => null,
      put: () => {
        starts++;
      },
    },
    PROVIDER_BUDGET: {
      idFromName() {
        starts++;
        throw Error();
      },
    },
  });
  const headers = { authorization: "Bearer " + token() };
  assert.equal(
    (await run({ domain: "example.org" }, { headers })).data.feedIssue,
    "PENDING",
  );
  assert.equal(
    (
      await run(
        { prefixes: ["AAAAAA=="] },
        { path: "/v1/threat-hashes", headers },
      )
    ).data.feedIssue,
    "PENDING",
  );
  assert.equal(starts, 0);
  assert.equal(db.rawDb.prepare("SELECT count(*) n FROM feed_runs").get().n, 0);
  assert(
    !calls.some(
      (c) => c.url.includes("abuse.ch") || c.url.includes("/ranking/"),
    ),
  );
});

test("manual refresh requires a configured operator and one fixed target", async () => {
  const { bindings, token } = sessionFixture();
  const path = "/v1/refresh";
  const headers = { authorization: "Bearer " + token() };
  const input = { target: "radar" };
  const { run, calls } = setup(radarResponse, {
    ...bindings,
    RADAR_TOKEN: "mock",
    REPUTATION: { put: async () => {} },
  });
  assert.equal((await run(input, { path })).status, 401);
  assert.equal(
    (
      await run(input, {
        path,
        headers: { authorization: "Bearer " + token({ sub: "user_Other" }) },
      })
    ).status,
    403,
  );
  assert.equal(
    (
      await setup(assert.fail, { ...bindings, CLERK_ADMIN_IDS: undefined }).run(
        input,
        { path, headers },
      )
    ).status,
    403,
  );
  assert.equal((await run(null, { path, method: "GET", headers })).status, 405);
  for (const bad of [
    {},
    null,
    { target: "ignored" },
    { ...input, url: "https://example.org" },
    { ...input, force: true },
  ]) {
    assert.equal((await run(bad, { path, headers })).status, 400);
  }
  assert.equal(calls.length, 0);
  assert.deepEqual((await run(input, { path, headers })).data, {
    target: "radar",
    radar: "ok",
    feeds: null,
  });
  assert.equal(calls.length, 1);
  assert.equal((await run({ target: "feeds" }, { path, headers })).status, 503);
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
