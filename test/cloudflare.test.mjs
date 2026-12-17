import test from "node:test";
import assert from "node:assert/strict";
import { setup, clear, flagged } from "./helpers.mjs";
import { refreshRadar } from "../src/cloudflare.ts";

const domain = "example.org";
const host = { domain };
const budget = (status = 204) => ({
  idFromName: (v) => v,
  get: () => ({ fetch: async () => new Response(null, { status }) }),
});
const intel = {
  INTEL_TOKEN: "intelKey",
  INTEL_ACCOUNT_ID: "f".repeat(32),
  PROVIDER_BUDGET: budget(),
};
const scan = {
  SCANNER_TOKEN: "scannerKey",
  SCANNER_ACCOUNT_ID: "a".repeat(32),
  PROVIDER_BUDGET: budget(),
};
const submit = { path: "/v1/public-scan" };
const poll = { path: submit.path + "/result" };
const body = { domain, userInitiated: true, publishPublicly: true };
const uuid = "db3bc5f8-6ca4-4b96-8ad6-5d08740c4e56";
const question = (ip, ttl = 100, name = domain) =>
  Response.json({
    Status: 0,
    Question: [{ type: 1, name: name + "." }],
    Answer: [{ type: 1, data: ip, TTL: ttl }],
  });
const google = (url) => url.includes("safebrowsing.googleapis.com");
const dns = { ENABLE_DNS: "true" };

test("DNS is opt-in and ordinary checks never send a public scan", async () => {
  const { run, calls } = setup(clear, { ...scan, ...intel });
  const { data } = await run(host);
  assert.equal(data.evidence.dns, "DISABLED");
  assert.equal(data.evidence.intel, "SKIPPED");
  assert.equal(calls.length, 1);
});
test("filtered DNS caps TTL and sends only hostname to the security resolver", async () => {
  const { run, calls } = setup(
    (url) => (google(url) ? clear() : question("192.0.2.2", 42)),
    dns,
  );
  const { data } = await run(host);
  assert.equal(data.ttlSeconds, 42);
  assert.equal(data.evidence.dns, "NO_FILTER_SIGNAL");
  const doh = calls.find((c) => !google(c.url));
  assert.equal(
    doh.url,
    "https://security.cloudflare-dns.com/dns-query?name=example.org&type=A",
  );
  assert.equal(doh.init.redirect, "manual");
  assert.deepEqual(doh.init.headers, { Accept: "application/dns-json" });
});
test("filter difference warns and may trigger a high-confidence intelligence block", async () => {
  const { run, calls } = setup(
    (url) => {
      if (google(url)) return clear();
      if (url.includes("/intel/domain"))
        return Response.json({
          success: true,
          result: { domain, risk_types: [{ name: "Phishing" }] },
        });
      return question(url.includes("security.") ? "0.0.0.0" : "192.0.2.1");
    },
    { ...dns, ...intel },
  );
  const { data } = await run(host);
  assert.equal(data.action, "BLOCK");
  assert.equal(data.evidence.dns, "FILTERED");
  assert.equal(data.evidence.intel, "PHISHING");
  assert(!data.attribution);
  assert.equal(calls.length, 4);
  assert.equal(calls.at(-1).init.headers.Authorization, "Bearer intelKey");
});
test("DNS failure, wrong echoed name and owner blackhole all hold navigation", async () => {
  for (const fn of [
    () => question("0.0.0.0"),
    () => question("192.0.2.1", 30, "wrong.org"),
    () => Response.json({ Status: 3 }),
    () => Response.redirect("https://example.com/"),
  ]) {
    const { data } = await setup(
      (url) => (google(url) ? clear() : fn()),
      dns,
    ).run(host);
    assert.equal(data.action, "HOLD");
    assert.equal(data.ttlSeconds, 0);
  }
});
test("direct Google match never depends on DNS or on extra intelligence", async () => {
  const { run, calls } = setup(
    (url) => (google(url) ? flagged(domain) : Response.json({ Status: 2 })),
    { ...dns, ...intel },
  );
  const { data } = await run(host);
  assert.equal(data.verdict, "HIGH_RISK");
  assert.equal(data.evidence.intel, "SKIPPED");
  assert.equal(calls.length, 2);
});
test("quota denied, wrong domain or failed intelligence never clears a suspected look-alike", async () => {
  const services = [
    { ...intel, PROVIDER_BUDGET: budget(429) },
    intel,
    { ...intel, PROVIDER_BUDGET: undefined },
  ];
  for (const config of services) {
    const { data } = await setup(
      (url) =>
        google(url)
          ? clear()
          : Response.json({
              success: true,
              result: { domain, risk_types: [{ name: "Malware" }] },
            }),
      config,
    ).run({ domain: "paypa1.com" });
    assert.equal(data.action, "WARN");
    assert(["LIMIT_REACHED", "UNAVAILABLE"].includes(data.evidence.intel));
  }
});
test("scheduled Radar refresh uses a fixed list and never transmits the checked hostname", async () => {
  let snapshot;
  const env = {
    RADAR_TOKEN: "radarKey",
    REPUTATION: {
      put: async (k, v) => {
        snapshot = JSON.parse(v);
      },
      get: async () => snapshot,
    },
  };
  const feed = [
    { domain: "example.org" },
    ...Array.from({ length: 9 }, (_, i) => ({
      domain: "example" + i + ".com",
    })),
  ];
  await refreshRadar(env, async (url, init) => {
    assert.equal(
      url,
      "https://api.cloudflare.com/client/v4/radar/ranking/top?rankingType=POPULAR&limit=100",
    );
    assert.equal(init.headers.Authorization, "Bearer radarKey");
    return Response.json({ success: true, result: { top_0: feed } });
  });
  await assert.rejects(
    refreshRadar(env, async () =>
      Response.json({ success: true, result: { top_0: [] } }),
    ),
  );
  const { run, calls } = setup(clear, env);
  assert.equal((await run(host)).data.evidence.radar, "LISTED");
  assert.equal((await run({ domain: "examp1e.org" })).data.action, "WARN");
  assert.equal(
    (await run({ domain: "example.net" })).data.action,
    "CONTINUE_CHECKS",
  );
  assert(calls.every((c) => google(c.url)));
  snapshot.updated = 0;
  assert.equal((await run(host)).data.evidence.radar, "UNAVAILABLE");
});
test("a ranked site never overrides a Google threat", async () => {
  const { run } = setup(() => flagged(domain), {
    RADAR_TOKEN: "t",
    REPUTATION: {
      get: async () => ({ domains: [domain], updated: Date.now() }),
    },
  });
  assert.equal((await run(host)).data.verdict, "HIGH_RISK");
});
test("public scan requires explicit consent and a registrable public root", async () => {
  const { run, calls } = setup(clear, scan);
  for (const input of [
    host,
    { ...body, publishPublicly: false },
    { ...body, userInitiated: false },
    { ...body, message: "private" },
    ...[
      "bit.ly",
      "abc.github.io",
      "abc.pages.dev",
      "192.168.1.1",
      "https://example.org/",
      "example.org/reset?token=xx",
      "private.example.org",
      "user@example.org",
      "example.org#secret",
    ].map((domain) => ({ ...body, domain })),
  ]) {
    assert.equal((await run(input, submit)).status, 400, JSON.stringify(input));
  }
  assert.equal(calls.length, 0);
});
test("disabled public scans and exhausted budgets cause no outbound requests", async () => {
  for (const options of [{}, { ...scan, PROVIDER_BUDGET: budget(429) }]) {
    const { run, calls } = setup(clear, options);
    assert([503, 429].includes((await run(body, submit)).status));
    assert.equal(calls.length, 0);
  }
});
test("asynchronous scanner only sends the root and returns a minimal verdict", async () => {
  for (const malicious of [true, false]) {
    let count = 0;
    const { run, calls } = setup(() => {
      count++;
      if (count === 1) return Response.json({ uuid });
      if (count === 2) return new Response(null, { status: 404 });
      return Response.json({
        task: { url: "https://example.org/", uuid, success: true },
        verdicts: { overall: { hasVerdicts: true, malicious } },
        secret: "PRIVATE",
      });
    }, scan);
    const queued = await run(body, submit);
    assert.equal(queued.status, 202);
    assert.equal(queued.headers.get("Retry-After"), "20");
    assert.deepEqual(JSON.parse(calls[0].init.body), {
      url: "https://example.org/",
      visibility: "Public",
    });
    assert.deepEqual(calls[0].init.headers, {
      "Content-Type": "application/json",
      Authorization: "Bearer scannerKey",
    });
    assert.equal(calls[0].init.redirect, "manual");
    const check = { domain, ticket: queued.data.ticket };
    assert.equal((await run(check, poll)).status, 202);
    const result = await run(check, poll);
    assert.equal(result.data.action, malicious ? "BLOCK" : "CONTINUE_CHECKS");
    assert.equal(result.data.scope, "PUBLIC_ROOT_ONLY");
    assert(!JSON.stringify(result.data).includes("PRIVATE"));
    assert(calls[2].url.endsWith("/result/" + uuid));
  }
});
test("forged and substituted tickets are rejected and unexpected reports fail closed", async () => {
  const { run, calls } = setup(
    () =>
      Response.json({
        uuid,
        task: { url: "https://unrelated.org/", uuid, success: true },
        verdicts: { overall: { hasVerdicts: true, malicious: false } },
      }),
    scan,
  );
  const {
    data: { ticket },
  } = await run(body, submit);
  for (const change of [
    { domain: "example.com", ticket },
    { domain, ticket: ticket + "0" },
    { domain, ticket: uuid },
  ])
    assert.equal((await run(change, poll)).status, 400);
  assert.equal(calls.length, 1);
  assert.equal((await run({ domain, ticket }, poll)).data.action, "HOLD");
});

test("failed, inconclusive and incomplete scanner responses hold instead of clearing", async () => {
  for (const [payload, expectedStatus, expectedError, expectedAction] of [
    [
      {
        task: { uuid, url: "https://example.org/", success: false },
        verdicts: { overall: { hasVerdicts: false, malicious: false } },
      },
      502,
      "SCAN_FAILED",
      "HOLD",
    ],
    [
      {
        task: { uuid, url: "https://example.org/", success: false },
        verdicts: { overall: { hasVerdicts: true, malicious: false } },
      },
      502,
      "SCAN_FAILED",
      "HOLD",
    ],
    [
      {
        task: { uuid, url: "https://example.org/", success: true },
        verdicts: { overall: { hasVerdicts: false, malicious: false } },
      },
      502,
      "SCAN_INCONCLUSIVE",
      "HOLD",
    ],
    [
      {
        task: { uuid, url: "https://example.org/" },
        verdicts: { overall: { malicious: false } },
      },
      502,
      "SCAN_UNVERIFIED",
      "HOLD",
    ],
    [
      {
        task: { uuid, url: "https://example.org/", success: true },
        verdicts: { overall: { malicious: false } },
      },
      502,
      "SCAN_UNVERIFIED",
      "HOLD",
    ],
    [
      {
        task: {
          uuid,
          url: "https://example.org/",
          status: "InProgress",
        },
        verdicts: { overall: {} },
      },
      202,
      undefined,
      "HOLD",
    ],
  ]) {
    let step = 0;
    const { run } = setup(() => {
      step++;
      if (step === 1) return Response.json({ uuid });
      return Response.json(payload);
    }, scan);
    const queued = await run(body, submit);
    const polled = await run(
      { domain, ticket: queued.data.ticket },
      poll,
    );
    assert.equal(polled.status, expectedStatus, JSON.stringify(payload));
    assert.equal(polled.data.action, expectedAction, JSON.stringify(payload));
    if (expectedError) assert.equal(polled.data.error, expectedError);
    else assert.equal(polled.data.status, "PENDING");
  }
});

test("Intelligence-only testing distinguishes access, quota, transport and validation failures", async () => {
  const target = { domain: "testsafebrowsing.appspot.com" };
  const headers = { "X-Aegis-Providers": "intel" };
  const reply = (fields) => () =>
    Response.json({
      success: true,
      result: { domain: target.domain, ...fields },
    });
  const denied = (status) => () =>
    Response.json(
      { errors: [{ code: 10000, message: "PRIVATE" }] },
      { status },
    );
  for (const [handler, diagnostic, config] of [
    [denied(403), "HTTP_403_CF_10000"],
    [denied(429), "HTTP_429_CF_10000"],
    [
      () => Response.json({ success: false, errors: [{ code: "PRIVATE" }] }),
      "API_ERROR",
    ],
    [
      () => {
        throw Error("PRIVATE");
      },
      "NETWORK",
    ],
    [() => new Response("PRIVATE"), "INVALID_RESPONSE"],
    [reply({ domain: "appspot.com", risk_types: [] }), "DOMAIN_MISMATCH"],
    [reply({ risk_types: "PRIVATE" }), "INVALID_RISK_LIST"],
    [reply({ risk_types: [{}] }), "INVALID_RISK_LIST"],
    [denied(500), "LOCAL_LIMIT", { PROVIDER_BUDGET: budget(429) }],
    [denied(500), "BUDGET_ERROR", { PROVIDER_BUDGET: budget(503) }],
  ]) {
    const { run, calls } = setup(handler, {
      ...intel,
      ...config,
      LOCAL_PROVIDER_TESTING: "true",
    });
    const { data } = await run(target, { headers });
    assert.equal(data.intelDiagnostic, diagnostic);
    assert.equal(data.action, "HOLD");
    assert(!JSON.stringify(data).includes("PRIVATE"));
    assert(!JSON.stringify(data).includes(intel.INTEL_TOKEN));
    assert.equal(calls.length, config ? 0 : 1);
    if (!config) {
      const url = new URL(calls[0].url);
      assert.equal(url.origin, "https://api.cloudflare.com");
      assert.equal(url.searchParams.get("domain"), target.domain);
    }
  }
  for (const [risk_types, status, action] of [
    [[], "NO_MATCH", "HOLD"],
    [[{ name: "Phishing" }], "PHISHING", "BLOCK"],
  ]) {
    const { run } = setup(reply({ risk_types }), {
      ...intel,
      LOCAL_PROVIDER_TESTING: "true",
    });
    const { data } = await run(target, { headers });
    assert.equal(data.evidence.intel, status);
    assert.equal(data.action, action);
    assert(!data.intelDiagnostic);
  }
  const normal = setup((url) => (google(url) ? clear() : denied(403)()), intel);
  const { data } = await normal.run({ domain: "paypa1.com" });
  assert.equal(data.evidence.intel, "UNAVAILABLE");
  assert(!("intelDiagnostic" in data));
});

test("Cloudflare optional risk lists distinguish unclassified, explicit no match and inherited warnings", async () => {
  const target = { domain: "apple.com" };
  const headers = { "X-Aegis-Providers": "intel" };
  for (const [fields, expected, action, score] of [
    [{}, "NO_CLASSIFICATION", "HOLD", undefined],
    [{ risk_types: null, risk_score: 0 }, "NO_CLASSIFICATION", "HOLD", 0],
    [
      { risk_score: 0.74, inherited_risk_types: [] },
      "NO_CLASSIFICATION",
      "HOLD",
      0.74,
    ],
    [{ risk_types: [], risk_score: 0 }, "NO_MATCH", "HOLD", 0],
    [{ risk_score: 12 }, "NO_CLASSIFICATION", "HOLD", undefined],
    [{ risk_score: "PRIVATE" }, "NO_CLASSIFICATION", "HOLD", undefined],
    [
      { inherited_risk_types: [{ name: "Phishing" }] },
      "OTHER_RISK",
      "WARN",
      undefined,
    ],
    [
      { risk_types: [{ name: "Malware" }], risk_score: 1 },
      "MALWARE",
      "BLOCK",
      1,
    ],
  ]) {
    const { run, calls } = setup(
      () =>
        Response.json({
          success: true,
          result: { ...target, ...fields, metadata: "PRIVATE" },
        }),
      { ...intel, LOCAL_PROVIDER_TESTING: "true" },
    );
    const { data } = await run(target, { headers });
    assert.equal(data.evidence.intel, expected);
    assert.equal(data.intelRiskScore, score);
    assert.equal(data.action, action);
    assert.equal(data.ttlSeconds, 0);
    assert.equal(data.intelDiagnostic, undefined);
    assert(!JSON.stringify(data).includes("PRIVATE"));
    assert.equal(calls.length, 1);
  }
  const { run } = setup(
    (url) =>
      google(url)
        ? clear()
        : Response.json({
            success: true,
            result: { domain: "paypa1.com", risk_score: 0.9 },
          }),
    intel,
  );
  const { data } = await run({ domain: "paypa1.com" });
  assert.equal(data.action, "WARN");
  assert.equal(data.evidence.intel, "NO_CLASSIFICATION");
  assert(!("intelRiskScore" in data));
});

test("URL Intelligence requires explicit consent, strips fragments, and handles risk_type and shared quota", async () => {
  const endpoint = "/v1/url-intel";
  const valid = {
    url: "https://example.org/uploads/malicious-file?item=1#secret-fragment",
    userInitiated: true,
    sendFullUrl: true,
  };
  {
    const { run, calls } = setup(clear, intel);
    for (const bad of [
      { url: "https://example.org/a", userInitiated: true },
      { url: "https://example.org/a", sendFullUrl: true },
      { url: "https://example.org/a", userInitiated: false, sendFullUrl: true },
      { ...valid, extra: true },
      { ...valid, url: "https://user:pass@example.org/a" },
      { ...valid, url: "https://127.0.0.1/a" },
      { ...valid, url: "https://example.org:8443/a" },
      { ...valid, url: "ftp://example.org/a" },
    ]) {
      assert.equal((await run(bad, { path: endpoint })).status, 400);
    }
    assert.equal(calls.length, 0);
    const short = await run(
      { ...valid, url: "https://bit.ly/abc" },
      { path: endpoint },
    );
    assert.equal(short.data.scope, "UNRESOLVED");
    assert.equal(short.data.action, "HOLD");
    assert.equal(calls.length, 0);
  }

  for (const [resultPayload, expectedStatus, expectedAction, categories] of [
    [
      {
        full_url: "https://example.org/uploads/malicious-file?item=1",
        hostname: "example.org",
        url_path: "/uploads/malicious-file",
        risk_type: [{ id: 1, name: "Phishing" }],
        content_categories: [{ id: 2, name: "Malicious" }],
      },
      "PHISHING",
      "BLOCK",
      ["Malicious"],
    ],
    [
      {
        full_url: "https://example.org/uploads/malicious-file?item=1",
        hostname: "example.org",
        risk_type: [{ name: "Malware" }],
      },
      "MALWARE",
      "BLOCK",
      undefined,
    ],
    [
      {
        hostname: "example.org",
        risk_type: [{ name: "Spam" }],
      },
      "OTHER_RISK",
      "WARN",
      undefined,
    ],
    [
      {
        hostname: "example.org",
        risk_type: [],
      },
      "NO_MATCH",
      "HOLD",
      undefined,
    ],
    [
      {
        hostname: "example.org",
      },
      "NO_CLASSIFICATION",
      "HOLD",
      undefined,
    ],
    [
      {},
      "NO_CLASSIFICATION",
      "HOLD",
      undefined,
    ],
    [
      {
        full_url: "",
        hostname: "",
        url_path: "",
        risk_type: [],
        content_categories: [],
      },
      "NO_CLASSIFICATION",
      "HOLD",
      undefined,
    ],
    [
      {
        hostname: "",
        full_url: "",
      },
      "NO_CLASSIFICATION",
      "HOLD",
      undefined,
    ],
    [
      {
        full_url: "https://sub.example.org/uploads/malicious-file?item=1",
        hostname: "example.org",
        risk_type: [],
      },
      "UNAVAILABLE",
      "HOLD",
      undefined,
    ],
    [
      {
        hostname: "other.org",
        risk_type: [],
      },
      "UNAVAILABLE",
      "HOLD",
      undefined,
    ],
  ]) {
    const { run, calls } = setup(
      () => Response.json({ success: true, result: resultPayload }),
      { ...intel, LOCAL_PROVIDER_TESTING: "true" },
    );
    const { status, data } = await run(valid, { path: endpoint });
    assert.equal(status, 200);
    assert.equal(data.scope, "URL_INTEL");
    assert.equal(data.evidence.urlIntel, expectedStatus);
    if (expectedStatus === "NO_CLASSIFICATION")
      assert.deepEqual(data.reasons, ["CF_URL_INTEL_NO_CLASSIFICATION"]);
    assert.equal(data.action, expectedAction);
    assert.deepEqual(data.contentCategories, categories);
    assert.equal(data.ttlSeconds, 0);
    assert.equal(calls.length, 1);
    const api = new URL(calls[0].url);
    assert.equal(
      api.pathname,
      "/client/v4/accounts/" + intel.INTEL_ACCOUNT_ID + "/intel/url",
    );
    assert.equal(
      api.searchParams.get("url"),
      "https://example.org/uploads/malicious-file?item=1",
    );
    assert(!calls[0].url.includes("secret-fragment"));
  }

  for (const full_url of [
    "https://example.org/other-path?item=1",
    "https://example.org/uploads/malicious-file?item=2",
    "http://example.org/uploads/malicious-file?item=1",
  ]) {
    const { run } = setup(
      () => Response.json({ success: true, result: { full_url, risk_type: [{ name: "Phishing" }] } }),
      { ...intel, LOCAL_PROVIDER_TESTING: "true" },
    );
    const { data } = await run(valid, { path: endpoint });
    assert.equal(data.action, "HOLD");
    assert.equal(data.intelDiagnostic, "URL_MISMATCH");
    assert.equal(data.evidence.urlIntel, "UNAVAILABLE");
  }

  // Tolerate parent/apex `hostname` rollup when `full_url` confirms the exact requested host.
  {
    const { run } = setup(
      () =>
        Response.json({
          success: true,
          result: {
            full_url: "https://testsafebrowsing.appspot.com/s/malware.html",
            hostname: "appspot.com",
            risk_type: [{ name: "Malware" }],
          },
        }),
      { ...intel, LOCAL_PROVIDER_TESTING: "true" },
    );
    const { data } = await run(
      {
        url: "https://testsafebrowsing.appspot.com/s/malware.html",
        userInitiated: true,
        sendFullUrl: true,
      },
      { path: endpoint },
    );
    assert.equal(data.evidence.urlIntel, "MALWARE");
    assert.equal(data.action, "BLOCK");
  }

  const limited = setup(clear, {
    ...intel,
    PROVIDER_BUDGET: budget(429),
    LOCAL_PROVIDER_TESTING: "true",
  });
  const limRes = await limited.run(valid, { path: endpoint });
  assert.equal(limRes.data.evidence.urlIntel, "LIMIT_REACHED");
  assert.equal(limRes.data.intelDiagnostic, "LOCAL_LIMIT");
  assert.equal(limRes.data.action, "HOLD");
  assert.equal(limited.calls.length, 0);
});

test("hosted URL diagnostics distinguish a blank record from an upstream denial", async () => {
  const input = { url: "https://example.org/", userInitiated: true, sendFullUrl: true };
  const options = { path: "/v1/url-intel" };
  const blank = setup(() => Response.json({
    success: true,
    result: { hostname: "", full_url: "", url_path: "", risk_type: [] },
  }), intel);
  const result = await blank.run(input, options);
  assert.equal(result.data.evidence.urlIntel, "NO_CLASSIFICATION");
  assert.equal(result.data.action, "HOLD");
  const denied = setup(() => Response.json({
    errors: [{ code: 12345, message: "PRIVATE" }],
  }, { status: 403 }), intel);
  const failure = await denied.run(input, options);
  assert.equal(failure.data.intelDiagnostic, "HTTP_403");
  assert.equal(failure.data.action, "HOLD");
  assert.doesNotMatch(JSON.stringify(failure.data), /12345|PRIVATE|intelKey/);
});

test("manual full URL scanner requires explicit opt-in, strips fragments, and isolates ticket scope", async () => {
  const fullSubmit = {
    url: "https://sub.example.org/login?next=1#frag",
    userInitiated: true,
    publishPublicly: true,
    scanFullUrl: true,
  };
  {
    const { run, calls } = setup(clear, scan);
    for (const bad of [
      { url: fullSubmit.url, userInitiated: true, publishPublicly: true },
      { ...fullSubmit, scanFullUrl: false },
      { ...fullSubmit, url: "https://bit.ly/abc" },
      { ...fullSubmit, url: "https://127.0.0.1/test" },
    ]) {
      assert.equal((await run(bad, submit)).status, 400);
    }
    assert.equal(calls.length, 0);
  }
  let count = 0;
  const { run, calls } = setup(() => {
    count++;
    if (count === 1) return Response.json({ uuid });
    return Response.json({
      task: {
        uuid,
        url: "https://sub.example.org/login?next=1",
        success: true,
      },
      verdicts: { overall: { hasVerdicts: true, malicious: true } },
    });
  }, scan);
  const queued = await run(fullSubmit, submit);
  assert.equal(queued.status, 202);
  assert.equal(
    JSON.parse(calls[0].init.body).url,
    "https://sub.example.org/login?next=1",
  );
  // Root-only poll cannot reuse a full-URL ticket, and vice versa.
  assert.equal(
    (await run({ domain: "example.org", ticket: queued.data.ticket }, poll))
      .status,
    400,
  );
  const result = await run(
    {
      url: "https://sub.example.org/login?next=1",
      ticket: queued.data.ticket,
    },
    poll,
  );
  assert.equal(result.status, 200);
  assert.equal(result.data.scope, "PUBLIC_URL");
  assert.equal(result.data.action, "BLOCK");
  assert.equal(result.data.signal, "MALICIOUS");
});

test("authenticated /v1/status exposes D1 health, Radar freshness, and DO quota usage", async () => {
  const { createMemoryThreatDb } = await import("./helpers.mjs");
  const { addInternalIndicator } = await import("../src/threat-db.ts");
  const db = createMemoryThreatDb();
  await addInternalIndicator(db, {
    host: "evil-status.org",
    threatType: "MALWARE",
  });
  const env = {
    THREAT_DB: db,
    RADAR_TOKEN: "radarKey",
    REPUTATION: {
      get: async () => ({
        updated: Date.now(),
        domains: ["example.org", "cloudflare.com"],
      }),
    },
    PROVIDER_BUDGET: {
      idFromName: (v) => v,
      get: () => ({
        fetch: async () =>
          Response.json({
            month: "2026-12",
            intel: { used: 7, limit: 60 },
            scanner: { used: 2, limit: 100 },
          }),
      }),
    },
  };
  const { run } = setup(clear, env);
  assert.equal(
    (await run(null, { method: "GET", path: "/v1/status", headers: { authorization: "Bearer bad" } }))
      .status,
    401,
  );
  const res = await run(null, { method: "GET", path: "/v1/status" });
  assert.equal(res.status, 200);
  assert.equal(res.data.database.healthy, true);
  assert.equal(res.data.database.totalIndicators, 1);
  assert.equal(res.data.radar.fresh, true);
  assert.equal(res.data.radar.domainCount, 2);
  assert.deepEqual(res.data.quotas, {
    month: "2026-12",
    intel: { used: 7, limit: 60 },
    scanner: { used: 2, limit: 100 },
  });
});
