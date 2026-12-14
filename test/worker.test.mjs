import { test } from "node:test";
import assert from "node:assert/strict";
import { setup, clear, flagged, digest } from "./helpers.mjs";

const standard = { domain: "example.org" };
const bitly = { bitlyCode: "Example_1", userInitiated: true };
test("only public liveness is unauthenticated", async () => {
  const { run } = setup(clear, { AEGIS_TOKEN: undefined });
  assert.equal(
    (await run(null, { method: "GET", path: "/health" })).status,
    200,
  );
  assert.equal((await run(standard)).status, 503);
  assert.equal(
    (
      await setup().run(standard, {
        headers: { authorization: "Bearer incorrect" },
      })
    ).status,
    401,
  );
});
test("routing, quotas and body limits", async () => {
  const { run, calls } = setup();
  for (const [opts, status] of [
    [{ method: "GET" }, 405],
    [{ path: "/other" }, 404],
    [{ path: "/v1/check?a=b" }, 400],
    [{ headers: { "content-type": "text/plain" } }, 415],
    [{ raw: "{" }, 400],
    [{ raw: " ".repeat(1025) }, 413],
  ])
    assert.equal((await run({}, opts)).status, status);
  assert.equal(calls.length, 0);
  const limited = setup(clear, {
    LIMITER: { limit: async () => ({ success: false }) },
  });
  assert.equal((await limited.run(standard)).status, 429);
});
test("reject raw URLs, message metadata, non-public names and malformed requests before forwarding", async () => {
  const { run, calls } = setup();
  for (const value of [
    null,
    [],
    { message: "PRIVATE", ...standard },
    { ...standard, otp: "1234" },
    { bitlyCode: "PRIVATE" },
    { ...bitly, bitlyCode: "test?token=PRIVATE" },
    { ...bitly, userInitiated: false },
    ...[
      "example.org/path",
      "127.0.0.1",
      "0x7f.0.0.1",
      "localhost",
      "co.uk",
      "a.local",
      "[::1]",
      "user@example.org",
      "https://example.org?token=PRIVATE",
      "a..com",
      "a.com:80",
      "foo\\bar.com",
      "foo%2ecom",
      "example.org\n",
      "localhost.",
      "a".repeat(64) + ".org",
    ].map((domain) => ({ domain })),
  ]) {
    const res = await run(value);
    assert.equal(res.status, 400, JSON.stringify(value));
    assert(!JSON.stringify(res.data).includes("PRIVATE"));
  }
  assert.equal(calls.length, 0);
});
test("no provider means no low-risk verdict", async () => {
  const { run, calls } = setup(clear, { GOOGLE_API_KEY: undefined });
  assert.equal((await run(standard)).data.verdict, "UNABLE_TO_VERIFY");
  assert.equal(
    (await run({ domain: "paypa1.com" })).data.verdict,
    "SUSPICIOUS",
  );
  assert.equal(calls.length, 0);
});
test("only 4-byte prefixes and no identifying headers are sent to Google", async () => {
  const { run, calls } = setup();
  const response = await run({ domain: "WWW.Example.ORG" });
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(response.data.scope, "HOST_ONLY");
  assert.equal(response.data.action, "CONTINUE_CHECKS");
  assert.equal(response.data.domain, "www.example.org");
  const { url, init } = calls[0];
  const api = new URL(url);
  assert.equal(
    api.origin + api.pathname,
    "https://safebrowsing.googleapis.com/v5/hashes:search",
  );
  assert.deepEqual(
    api.searchParams.getAll("hashPrefixes"),
    ["www.example.org", "example.org"].map((host) =>
      Buffer.from(digest(host), "base64").subarray(0, 4).toString("base64"),
    ),
  );
  assert.equal(api.searchParams.has("alt"), false);
  assert.deepEqual(init.headers, { "X-Goog-Api-Key": "mock-key" });
  assert.equal(init.redirect, "manual");
  assert.equal(init.body, undefined);
  assert(!url.includes("example.org"));
});
test("parent host match is enforced on subdomain", async () => {
  const { data } = await setup(() => flagged("example.org")).run({
    domain: "login.example.org",
  });
  assert.equal(data.verdict, "HIGH_RISK");
  assert.equal(data.action, "BLOCK");
  assert(data.attribution);
});
test("a prefix collision is not a full match", async () => {
  const changed = Buffer.from(digest("example.org"), "base64");
  changed[10] ^= 1;
  const { data } = await setup(() =>
    flagged("", [], changed.toString("base64")),
  ).run(standard);
  assert.equal(data.reputation, "NO_MATCH");
});
test("non-enforcing, frame-only and unknown attributes do not cause a block", async () => {
  for (const attr of ["FRAME_ONLY", "CANARY", "FUTURE"]) {
    const { data } = await setup(() => flagged("example.org", [attr])).run(
      standard,
    );
    assert.equal(data.reputation, "NO_MATCH");
    assert(!data.attribution);
  }
});
test("provider failures, malformed responses and redirects hold the page", async () => {
  for (const fn of [
    () => {
      throw Error("PRIVATE");
    },
    () => Response.redirect("https://example.org"),
    () => new Response("", { status: 429 }),
    () => Response.json({}),
    () => new Response("x".repeat(65537)),
    () => Response.json({ cacheDuration: "20s", fullHashes: null }),
    () => flagged("example.net"),
  ]) {
    const { run, calls } = setup(fn);
    const { data } = await run(standard);
    assert.equal(data.action, "HOLD");
    assert(!JSON.stringify(data).includes("PRIVATE"));
    assert.equal(calls.length, 1);
  }
});
test("shortener domain never stands in for a destination", async () => {
  const { run, calls } = setup();
  for (const domain of ["bit.ly", "tinyurl.com", "t.co", "www.bit.ly"]) {
    assert.equal((await run({ domain })).data.scope, "UNRESOLVED");
  }
  assert.equal(calls.length, 0);
  assert.equal(
    (await setup(clear, { BITLY_TOKEN: undefined }).run(bitly)).data.action,
    "HOLD",
  );
});
test("Bitly lookup never fetches the destination or relays its secrets", async () => {
  const { run, calls } = setup((url) =>
    url.includes("bitly.com")
      ? Response.json({
          long_url: "https://example.org/reset/PRIVATE?token=PRIVATE#PRIVATE",
        })
      : clear(),
  );
  const { data } = await run(bitly);
  assert.equal(data.domain, "example.org");
  assert.equal(data.ttlSeconds, 0);
  assert.equal(calls[0].url, "https://api-ssl.bitly.com/v4/expand");
  assert.equal(calls[0].init.redirect, "manual");
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    bitlink_id: "bit.ly/Example_1",
  });
  assert.equal(calls.length, 2);
  assert(!JSON.stringify([data, calls]).includes("PRIVATE"));
  await run(bitly);
  assert.equal(calls.length, 3);
  assert.equal(calls[2].url, calls[0].url);
});
test("private, nested and ambiguous expansion results stay unresolved", async () => {
  for (const long_url of [
    "https://127.0.0.1",
    "https://t.co/a",
    "https://user@foo.com",
    "file:///a",
    "https://example.org:444/",
    "javascript:void(0)",
    "http://169.254.169.254",
    "https://[::1]/",
  ]) {
    const { run, calls } = setup(() => Response.json({ long_url }));
    assert.equal((await run(bitly)).data.action, "HOLD");
    assert.equal(calls.length, 1);
  }
});
test("HTTP destinations get a warning even when reputation is clear", async () => {
  const { run } = setup((url) =>
    url.includes("bitly.com")
      ? Response.json({ long_url: "http://example.org" })
      : clear(),
  );
  assert.equal((await run(bitly)).data.action, "WARN");
});
test("shared prefix cache excludes raw names, supports cold starts, discards stale results", async () => {
  const map = new Map();
  const config = {
    ENABLE_GOOGLE_KV: "true",
    CACHE_SECRET: "x".repeat(32),
    REPUTATION: {
      get: async (k) => map.get(k),
      put: async (k, v) => map.set(k, JSON.parse(v)),
    },
  };
  const a = setup(clear, config);
  await a.run(standard);
  assert.equal(map.size, 1);
  assert(!JSON.stringify([...map]).includes("example.org"));
  const b = setup(clear, config);
  assert.equal((await b.run(standard)).data.verdict, "LOW_RISK");
  assert.equal(b.calls.length, 0);
  for (const record of map.values()) record.expires = 0;
  const c = setup(() => flagged("example.org"), config);
  assert.equal((await c.run(standard)).data.verdict, "HIGH_RISK");
  assert.equal(c.calls.length, 1);
});
test("memory reuses negative prefixes and honors zero-duration responses", async () => {
  const a = setup();
  await a.run(standard);
  await a.run(standard);
  assert.equal(a.calls.length, 1);
  const b = setup(() => Response.json({ cacheDuration: "0s" }));
  await b.run(standard);
  await b.run(standard);
  assert.equal(b.calls.length, 2);
});
test("KV outage leaves live lookup functional", async () => {
  const failure = async () => {
    throw Error();
  };
  const { run } = setup(clear, {
    ENABLE_GOOGLE_KV: "true",
    CACHE_SECRET: "k".repeat(32),
    REPUTATION: { get: failure, put: failure },
  });
  assert.equal((await run(standard)).data.verdict, "LOW_RISK");
});

test("local lookup diagnostics redact upstream messages and stay disabled by default", async () => {
  const error = (status, reason) => () =>
    Response.json(
      {
        error: {
          message: "PRIVATE",
          details: [{ reason, metadata: { key: "PRIVATE" } }],
        },
      },
      { status },
    );
  for (const [handler, expected] of [
    [error(403, "SERVICE_DISABLED"), "SERVICE_DISABLED"],
    [
      error(403, "API_KEY_HTTP_REFERRER_BLOCKED"),
      "API_KEY_HTTP_REFERRER_BLOCKED",
    ],
    [error(400, "API_KEY_INVALID"), "API_KEY_INVALID"],
    [error(403, "PRIVATE"), "HTTP_403"],
    [error(429, "PRIVATE"), "HTTP_429"],
    [error(503, "PRIVATE"), "HTTP_503"],
    [() => Response.redirect("https://example.org/PRIVATE"), "HTTP_302"],
    [() => Response.json({ cacheDuration: "PRIVATE" }), "INVALID_RESPONSE"],
    [() => new Response("PRIVATE"), "INVALID_RESPONSE"],
    [
      () => {
        throw Error("PRIVATE");
      },
      "NETWORK",
    ],
  ]) {
    for (const enabled of [false, true]) {
      const { run } = setup(
        handler,
        enabled ? { LOCAL_GOOGLE_DIAGNOSTICS: "true" } : {},
      );
      const { data } = await run({ domain: "apple.com" });
      assert.equal(data.googleDiagnostic, enabled ? expected : undefined);
      assert.deepEqual(data.reasons, ["PROVIDER_UNAVAILABLE"]);
      assert.equal(data.action, "HOLD");
      assert.equal(data.ttlSeconds, 0);
      assert(!JSON.stringify(data).includes("PRIVATE"));
    }
  }
});

test("local Google timeout is identified without retrying or caching a failure", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let count = 0;
  const { run } = setup(
    (url, { signal }) => {
      if (++count > 1) return clear();
      const response = new Promise((_, reject) =>
        signal.addEventListener("abort", () => reject(new Error("PRIVATE"))),
      );
      t.mock.timers.tick(6000);
      return response;
    },
    { LOCAL_GOOGLE_DIAGNOSTICS: "true" },
  );
  const { data } = await run(standard);
  assert.equal(data.googleDiagnostic, "TIMEOUT");
  assert.equal(data.action, "HOLD");
  assert.equal(count, 1);
  const next = await run(standard);
  assert.equal(next.data.verdict, "LOW_RISK");
  assert.equal(next.data.googleDiagnostic, undefined);
  assert.equal(count, 2);
});

const protobuf = (bytes) =>
  new Response(Uint8Array.from(bytes), {
    headers: { "content-type": "application/x-protobuf; charset=binary" },
  });
const duration = [0x12, 3, 8, 0xac, 2]; // 300 seconds
function binaryMatch(host, detail) {
  const hash = Buffer.from(digest(host), "base64");
  return [
    10,
    36 + detail.length,
    10,
    32,
    ...hash,
    18,
    detail.length,
    ...detail,
    ...duration,
  ];
}

test("Google binary response supports positive and negative matches, TTL and non-enforcing details", async () => {
  for (const [bytes, verdict] of [
    [duration, "LOW_RISK"],
    [binaryMatch("example.org", [8, 1]), "HIGH_RISK"],
    [binaryMatch("example.org", [8, 2]), "HIGH_RISK"],
    [binaryMatch("example.org", [8, 2, 18, 1, 2]), "LOW_RISK"],
    [binaryMatch("example.org", [8, 2, 16, 1]), "LOW_RISK"],
    [binaryMatch("example.org", [8, 99]), "LOW_RISK"],
  ]) {
    const { run, calls } = setup(() => protobuf(bytes));
    const { data } = await run(standard);
    assert.equal(data.verdict, verdict);
    assert.equal(
      data.action,
      verdict === "HIGH_RISK" ? "BLOCK" : "CONTINUE_CHECKS",
    );
    assert(data.ttlSeconds > 295 && data.ttlSeconds <= 300);
    await run(standard);
    assert.equal(calls.length, 1);
  }
});
test("malformed Google binary responses cannot clear a host", async () => {
  for (const bytes of [
    [],
    [18, 3, 8],
    [8, 1, ...duration],
    [10, 0, ...duration],
    binaryMatch("example.org", []),
    binaryMatch("example.net", [8, 1]),
  ]) {
    const { run } = setup(() => protobuf(bytes));
    assert.equal((await run(standard)).data.action, "HOLD");
  }
});
test("only the local console can choose providers, force intelligence and bypass Google cache", async () => {
  const calls = [];
  const { run } = setup(
    (url) => {
      calls.push(new URL(url).hostname);
      if (url.includes("intel/domain"))
        return Response.json({
          success: true,
          result: { domain: "example.org", risk_types: [] },
        });
      if (url.includes("dns-query"))
        return Response.json({
          Status: 0,
          Question: [{ type: 1, name: "example.org" }],
          Answer: [{ type: 1, data: "192.0.2.3", TTL: 120 }],
        });
      return clear();
    },
    {
      ENABLE_DNS: "true",
      LOCAL_PROVIDER_TESTING: "true",
      INTEL_TOKEN: "test",
      INTEL_ACCOUNT_ID: "a".repeat(32),
      PROVIDER_BUDGET: {
        idFromName: (v) => v,
        get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
      },
    },
  );
  for (const selected of ["", "google", "google", "dns", "intel"]) {
    const { data } = await run(standard, {
      headers: { "X-Aegis-Providers": selected },
    });
    if (selected !== "google") assert.equal(data.action, "HOLD");
  }
  assert.deepEqual(calls, [
    "safebrowsing.googleapis.com",
    "safebrowsing.googleapis.com",
    "security.cloudflare-dns.com",
    "api.cloudflare.com",
  ]);
  const production = setup();
  await production.run(standard, { headers: { "X-Aegis-Providers": "dns" } });
  assert.equal(production.calls.length, 1);
  assert.equal(
    new URL(production.calls[0].url).hostname,
    "safebrowsing.googleapis.com",
  );
});

test("manually selected Intelligence still warns about other risk on an ordinary domain", async () => {
  const { run } = setup(
    (url) =>
      url.includes("/intel/domain")
        ? Response.json({
            success: true,
            result: { domain: "example.org", risk_types: [{ name: "Other" }] },
          })
        : clear(),
    {
      LOCAL_PROVIDER_TESTING: "true",
      INTEL_TOKEN: "test",
      INTEL_ACCOUNT_ID: "a".repeat(32),
      PROVIDER_BUDGET: {
        idFromName: (v) => v,
        get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
      },
    },
  );
  const { data } = await run(standard, {
    headers: { "X-Aegis-Providers": "google,intel" },
  });
  assert.equal(data.action, "WARN");
  assert.equal(data.ttlSeconds, 0);
});
