import { setup, clear, flagged, digest } from "./helpers.mjs";
console.log(
  "Offline demonstration • all provider answers are synthetic. No outbound requests.",
);
const { run } = setup((url) => {
  if (url.startsWith("https://api-ssl.bitly.com/"))
    return Response.json({ long_url: "https://example.net/reset?token=demo" });
  const prefixes = new URL(url).searchParams.getAll("hashPrefixes");
  const target = Buffer.from(digest("example.net"), "base64")
    .subarray(0, 4)
    .toString("base64");
  return prefixes.includes(target) ? flagged("example.net") : clear();
});
for (const input of [
  { domain: "example.org" },
  { domain: "paypa1.com" },
  { domain: "bit.ly" },
  { bitlyCode: "Demo", userInitiated: true },
  { domain: "https://example.org/reset?token=demo" },
]) {
  const { data } = await run(input);
  console.log(
    input.domain?.includes("/") ? "Raw URL" : (input.domain ?? "Bitly code"),
    "→",
    data.verdict ?? data.error,
    data.action ?? "",
    data.reasons?.join(", ") ?? "",
  );
}

console.log("\nCloudflare v0.2 • synthetic providers, no real public reports");
const fakeId = "11111111-1111-4111-8111-111111111111";
const controller = setup(
  (url) => {
    if (url.includes("/v2/scan")) return Response.json({ uuid: fakeId });
    if (url.includes("/v2/result/"))
      return Response.json({
        task: { uuid: fakeId, url: "https://example.org/", success: true },
        verdicts: { overall: { hasVerdicts: true, malicious: true } },
      });
    if (url.includes("/intel/domain"))
      return Response.json({
        success: true,
        result: { domain: "examp1e.org", risk_types: [{ name: "Phishing" }] },
      });
    if (url.includes("/dns-query"))
      return Response.json({
        Status: 0,
        Question: [{ type: 1, name: "examp1e.org." }],
        Answer: [{ type: 1, data: "192.0.2.5", TTL: 180 }],
      });
    return clear();
  },
  {
    RADAR_TOKEN: "demo",
    REPUTATION: {
      get: async () => ({ updated: Date.now(), domains: ["example.org"] }),
    },
    PROVIDER_BUDGET: {
      idFromName: (id) => id,
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
    INTEL_ACCOUNT_ID: "a".repeat(32),
    INTEL_TOKEN: "demo",
    ENABLE_DNS: "true",
    SCANNER_ACCOUNT_ID: "a".repeat(32),
    SCANNER_TOKEN: "demo",
  },
);
const checked = await controller.run({ domain: "examp1e.org" });
console.log(checked.data.evidence, checked.data.action);
const queued = await controller.run(
  { domain: "example.org", userInitiated: true, publishPublicly: true },
  { path: "/v1/public-scan" },
);
const report = await controller.run(
  { domain: "example.org", ticket: queued.data.ticket },
  { path: "/v1/public-scan/result" },
);
console.log(
  "Public root simulation",
  queued.data.status,
  "→",
  report.data.status,
  report.data.action,
);
