import { dns, intelligence, radar, refreshRadar } from "./cloudflare.ts";
export { ProviderBudget } from "./cloudflare.ts";
import { scan } from "./scanner.ts";
import {
  BodyTooLarge,
  indicators,
  isShortener,
  parseInput,
  parsePrefixes,
  readJson,
} from "./input.ts";
import {
  expand,
  GoogleFailure,
  reputation,
  urlCandidates,
} from "./providers.ts";
import type { Env, Transport, Cache } from "./providers.ts";
import type { Input } from "./input.ts";

function json(data: unknown, status = 200, headers = {}) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      ...headers,
    },
  });
}
function error(code: string, status: number, headers = {}) {
  return json({ error: code }, status, headers);
}

async function authorised(header: string | null, secret: string) {
  if (!header || header.length > 512) return false;
  const digest = async (value: string) =>
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)),
    );
  const [actual, expected] = await Promise.all([
    digest(header),
    digest("Bearer " + secret),
  ]);
  let diff = 0;
  for (let n = 0; n < expected.length; n++) diff |= actual[n]! ^ expected[n]!;
  return diff === 0;
}

function unresolved(reason: string) {
  return json({
    scope: "UNRESOLVED",
    verdict: "UNABLE_TO_VERIFY",
    reasons: [reason],
    reputation: "NOT_CHECKED",
    ttlSeconds: 0,
    action: "HOLD",
  });
}

async function check(
  input: Input,
  env: Env,
  ctx: ExecutionContext,
  send: Transport,
  memory: Cache,
) {
  let host: string;
  const warnings: string[] = [];
  if ("bitlyCode" in input) {
    if (!env.BITLY_TOKEN) return unresolved("BITLY_NOT_CONFIGURED");
    try {
      const dest = await expand(input.bitlyCode, env.BITLY_TOKEN, send);
      host = dest.host;
      if (dest.http) warnings.push("UNENCRYPTED_DESTINATION");
    } catch {
      return unresolved("EXPANSION_FAILED");
    }
  } else host = input.domain;
  if (isShortener(host)) return unresolved("SHORT_LINK_REQUIRES_RESOLUTION");

  warnings.push(...indicators(host));
  let googleDiagnostic: string | undefined;
  const [rep, dnsResult, ranking] = await Promise.all([
    reputation(host, env, send, ctx, memory).catch((error) => {
      if (env.LOCAL_GOOGLE_DIAGNOSTICS === "true")
        googleDiagnostic =
          error instanceof GoogleFailure ? error.code : "LOCAL_ERROR";
      return null;
    }),
    dns(host, env, send),
    radar(host, env),
  ]);
  if (ranking === "LOOKALIKE") warnings.push("RADAR_LOOKALIKE");
  if (dnsResult.status === "FILTERED") warnings.push("DNS_FILTER_SIGNAL");
  const intelResult = await intelligence(
    host,
    env,
    send,
    env.LOCAL_PROVIDER_TESTING === "true" ||
      (!rep?.threat && warnings.length > 0),
  );
  const intel = intelResult.status;
  const directRisk = intel === "PHISHING" || intel === "MALWARE";
  const reasons = [...warnings];
  if (directRisk || intel === "OTHER_RISK") reasons.unshift("CF_" + intel);
  if (dnsResult.status === "INCONCLUSIVE") reasons.push("DNS_INCONCLUSIVE");
  if (rep?.threat) reasons.unshift(rep.threat);
  else if (!rep)
    reasons.push(
      env.GOOGLE_API_KEY ? "PROVIDER_UNAVAILABLE" : "PROVIDER_NOT_CONFIGURED",
    );
  else if (!directRisk) reasons.push("NO_HOST_MATCH");
  const verdict =
    rep?.threat || directRisk
      ? "HIGH_RISK"
      : warnings.length || intel === "OTHER_RISK"
        ? "SUSPICIOUS"
        : rep && dnsResult.status !== "INCONCLUSIVE"
          ? "LOW_RISK"
          : "UNABLE_TO_VERIFY";
  const action = {
    HIGH_RISK: "BLOCK",
    SUSPICIOUS: "WARN",
    LOW_RISK: "CONTINUE_CHECKS",
    UNABLE_TO_VERIFY: "HOLD",
  }[verdict];
  // A short code can be retargeted. Only its destination's reputation may be reused.
  const ttlSeconds =
    !rep ||
    "bitlyCode" in input ||
    warnings.length > 0 ||
    intel === "OTHER_RISK" ||
    verdict === "UNABLE_TO_VERIFY"
      ? 0
      : Math.min(
          dnsResult.status === "DISABLED" ? 900 : dnsResult.ttl,
          Math.max(0, Math.floor((rep.expires - Date.now()) / 1000)),
        );
  return json({
    scope: "HOST_ONLY",
    domain: host,
    verdict,
    action,
    reasons,
    ...(googleDiagnostic ? { googleDiagnostic } : {}),
    ...(env.LOCAL_PROVIDER_TESTING === "true" && "diagnostic" in intelResult
      ? { intelDiagnostic: intelResult.diagnostic }
      : {}),
    ...(env.LOCAL_PROVIDER_TESTING === "true" &&
    "riskScore" in intelResult &&
    intelResult.riskScore !== undefined
      ? { intelRiskScore: intelResult.riskScore }
      : {}),
    ttlSeconds,
    evidence: {
      google: !rep ? "UNAVAILABLE" : rep.threat ? "MATCH" : "NO_MATCH",
      dns: dnsResult.status,
      radar: ranking,
      intel,
    },
    reputation: directRisk
      ? "MATCH"
      : !rep
        ? "UNAVAILABLE"
        : rep.threat
          ? "MATCH"
          : "NO_MATCH",
    ...(rep?.threat
      ? {
          attribution: {
            label: "Advisory provided by Google",
            url: "https://developers.google.com/safe-browsing/v4/advisory",
          },
        }
      : {}),
  });
}

export function createWorker(send: Transport) {
  const memory: Cache = new Map();
  return {
    async scheduled(
      _event: ScheduledController,
      env: Env,
      _ctx: ExecutionContext,
    ) {
      await refreshRadar(env, send);
    },
    async fetch(
      req: Request,
      env: Env,
      ctx: ExecutionContext,
    ): Promise<Response> {
      try {
        const url = new URL(req.url);
        if (url.search) return error("QUERY_FORBIDDEN", 400);
        if (url.pathname === "/health" && req.method === "GET")
          return json({ status: "ok", version: 1 });
        const isScan =
          url.pathname === "/v1/public-scan" ||
          url.pathname === "/v1/public-scan/result";
        const isUrlLookup = url.pathname === "/v1/url-hashes";
        if (!isScan && !isUrlLookup && url.pathname !== "/v1/check")
          return error("NOT_FOUND", 404);
        if (req.method !== "POST")
          return error("METHOD_NOT_ALLOWED", 405, { Allow: "POST" });
        if (!env.AEGIS_TOKEN || env.AEGIS_TOKEN.length < 32 || !env.LIMITER)
          return error("NOT_READY", 503);
        if (
          !(await authorised(req.headers.get("authorization"), env.AEGIS_TOKEN))
        )
          return error("UNAUTHORIZED", 401);
        // One team token, one per-location budget. No IP or device identifier needed.
        if (!(await env.LIMITER.limit({ key: "team-v1" })).success)
          return error("RATE_LIMITED", 429, { "Retry-After": "60" });
        if (
          req.headers
            .get("content-type")
            ?.split(";")[0]
            ?.trim()
            .toLowerCase() !== "application/json" ||
          req.headers.has("content-encoding")
        )
          return error("JSON_REQUIRED", 415);
        let data: unknown;
        try {
          data = await readJson(req, 1024);
        } catch (e) {
          return e instanceof BodyTooLarge
            ? error("TOO_LARGE", 413)
            : error("INVALID_JSON", 400);
        }
        if (isUrlLookup) {
          const prefixes = parsePrefixes(data);
          if (!prefixes) return error("INVALID_PREFIXES", 400);
          if (!env.GOOGLE_API_KEY) return error("PROVIDER_NOT_CONFIGURED", 503);
          const diagnostic = env.LOCAL_GOOGLE_DIAGNOSTICS === "true";
          try {
            return json(
              await urlCandidates(
                prefixes,
                env.GOOGLE_API_KEY,
                send,
                env.LOCAL_PROVIDER_TESTING === "true" ? new Map() : memory,
                diagnostic,
              ),
            );
          } catch (failure) {
            return json(
              {
                error: "PROVIDER_UNAVAILABLE",
                ...(diagnostic && failure instanceof GoogleFailure
                  ? { googleDiagnostic: failure.code }
                  : {}),
              },
              502,
            );
          }
        }
        if (isScan) {
          const out = await scan(
            data,
            url.pathname.endsWith("/result"),
            env,
            send,
          );
          return json(
            out.body,
            out.status,
            out.status === 429 || out.status === 202
              ? { "Retry-After": "20" }
              : {},
          );
        }
        const input = parseInput(data);
        if (!input) return error("INVALID_INPUT", 400);
        // The local console sets this binding only on its private emulator.
        // Production ignores selection headers and retains its normal policy.
        if (env.LOCAL_PROVIDER_TESTING === "true" && "domain" in input) {
          const selected = new Set(
            req.headers.get("x-aegis-providers")?.split(","),
          );
          const local = {
            ...env,
            GOOGLE_API_KEY: selected.has("google")
              ? env.GOOGLE_API_KEY
              : undefined,
            ENABLE_DNS: selected.has("dns") ? env.ENABLE_DNS : "false",
            RADAR_TOKEN: selected.has("radar") ? env.RADAR_TOKEN : undefined,
            INTEL_TOKEN: selected.has("intel") ? env.INTEL_TOKEN : undefined,
            // Keep Radar's KV binding, but use fresh Google evidence on each test.
            CACHE_SECRET: undefined,
          };
          return await check(input, local, ctx, send, new Map());
        }
        return await check(input, env, ctx, send, memory);
      } catch {
        return error("SERVICE_UNAVAILABLE", 503);
      }
    },
  };
}

export default createWorker((url, init) =>
  fetch(url, init),
) satisfies ExportedHandler<Env>;
