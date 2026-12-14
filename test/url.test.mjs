import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { flagged, setup } from "./helpers.mjs";

const path = "/v1/url-hashes";
const full = createHash("sha256")
  .update("example.org/a?test=value")
  .digest("base64");
const prefix = Buffer.from(full, "base64").subarray(0, 4).toString("base64");
const payload = { prefixes: [prefix] };
const batch = Array.from({ length: 30 }, (_, i) =>
  Buffer.from([i, 255, 1, 250]).toString("base64"),
);

test("URL lookup authenticates, limits and accepts only 1–30 unique four-byte prefixes", async () => {
  const { run, calls } = setup();
  for (const input of [
    null,
    [],
    {},
    { url: "https://example.org/" },
    { ...payload, domain: "example.org" },
    ...[
      null,
      [],
      [1],
      [full],
      ["AAAAAB=="],
      [prefix, prefix],
      [...batch, prefix],
    ].map((prefixes) => ({ prefixes })),
  ]) {
    assert.equal((await run(input, { path })).status, 400);
  }
  assert.equal(
    (await run(payload, { path, headers: { authorization: "Bearer nope" } }))
      .status,
    401,
  );
  assert.equal((await run(payload, { path: path + "?data" })).status, 400);
  assert.equal((await run(payload, { path, method: "GET" })).status, 405);
  assert.equal(calls.length, 0);
  for (const [status, env] of [
    [429, { LIMITER: { limit: async () => ({ success: false }) } }],
    [503, { GOOGLE_API_KEY: undefined }],
  ]) {
    const service = setup(undefined, env);
    assert.equal((await service.run(payload, { path })).status, status);
    assert.equal(service.calls.length, 0);
  }
  const res = await run({ prefixes: batch }, { path });
  assert.equal(res.status, 200);
  assert.equal(res.data.prefixCount, 30);
  assert.equal(calls.length, 1);
  assert.deepEqual(
    new URL(calls[0].url).searchParams.getAll("hashPrefixes"),
    batch,
  );
});

test("Google receives prefixes only, clients receive filtered candidates and no key or verdict", async () => {
  const { run, calls } = setup(() => flagged("", [], full));
  for (let i = 0; i < 2; i++) {
    const { status, headers, data } = await run(payload, { path });
    assert.equal(status, 200);
    assert.match(headers.get("cache-control"), /no-store/);
    assert.deepEqual(data.matches, [{ full, threat: "SOCIAL_ENGINEERING" }]);
    assert.equal(data.scope, "URL_HASHES");
    assert.equal(data.prefixCount, 1);
    assert.ok(data.ttlSeconds > 0 && data.ttlSeconds <= 300);
    assert.equal(data.verdict, undefined);
    assert.ok(!JSON.stringify(data).includes("mock-key"));
  }
  assert.equal(calls.length, 1);
  const url = new URL(calls[0].url);
  assert.equal(
    url.origin + url.pathname,
    "https://safebrowsing.googleapis.com/v5/hashes:search",
  );
  assert.deepEqual([...url.searchParams], [["hashPrefixes", prefix]]);
  assert.equal(calls[0].init.body, undefined);
  assert.equal(
    new Headers(calls[0].init.headers).get("X-Goog-Api-Key"),
    "mock-key",
  );
  const ignored = setup(() => flagged("", ["FRAME_ONLY"], full));
  assert.deepEqual((await ignored.run(payload, { path })).data.matches, []);
});
test("URL failures cannot become negative matches and diagnostics stay local", async () => {
  for (const response of [
    () => flagged("unrelated.com"),
    () => Response.json({}),
    () => new Response("private", { status: 403 }),
  ]) {
    const { status, data } = await setup(response).run(payload, { path });
    assert.equal(status, 502);
    assert.deepEqual(data, { error: "PROVIDER_UNAVAILABLE" });
  }
  const provider = setup(() => new Response("private", { status: 403 }), {
    LOCAL_GOOGLE_DIAGNOSTICS: "true",
  });
  assert.deepEqual((await provider.run(payload, { path })).data, {
    error: "PROVIDER_UNAVAILABLE",
    googleDiagnostic: "HTTP_403",
  });
});
test("local URL tests use fresh protobuf responses", async () => {
  const { run, calls } = setup(
    () =>
      new Response(Uint8Array.of(18, 3, 8, 172, 2), {
        headers: { "Content-Type": "application/x-protobuf" },
      }),
    { LOCAL_PROVIDER_TESTING: "true" },
  );
  for (let i = 0; i < 2; i++)
    assert.deepEqual((await run(payload, { path })).data.matches, []);
  assert.equal(calls.length, 2);
});
