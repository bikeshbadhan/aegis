import { clerkUser } from "./auth.ts";
import {
  dns,
  intelligence,
  radar,
  radarMetadata,
  refreshRadar,
  urlIntelligence,
} from "./cloudflare.ts";
export { ProviderBudget } from "./cloudflare.ts";
import { enabledFeeds, feedHealth } from "./feed-health.ts";
import { refreshThreatFeeds } from "./feeds.ts";
import { scan } from "./scanner.ts";
import {
  getThreatDbHealth,
  lookupHostThreats,
  lookupThreatPrefixes,
} from "./threat-db.ts";
import {
  BodyTooLarge,
  indicators,
  isShortener,
  parseInput,
  parsePrefixes,
  parseUrlIntelInput,
  readJson,
} from "./input.ts";
import {
  expand,
  record,
  GoogleFailure,
  reputation,
  urlCandidates,
} from "./providers.ts";
import type { Env, Transport, Cache } from "./providers.ts";
import type { Input, UrlIntelInput } from "./input.ts";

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

async function refreshFeeds(env: Env, send: Transport) {
  const ns = env.PROVIDER_BUDGET;
  if (env.AUTH_MODE !== "clerk" || !ns) return refreshThreatFeeds(env, send);
  const coordinator = ns.get(ns.idFromName("aegis-feed-refresh-v1"));
  const response = await coordinator.fetch("https://internal/refresh-feeds", {
    method: "POST",
  });
  if (!response.ok) throw Error("Feed refresh unavailable");
  return response.json<Awaited<ReturnType<typeof refreshThreatFeeds>>>();
}

async function manualRefresh(input: unknown, env: Env, send: Transport) {
  if (
    !record(input) ||
    Object.keys(input).length !== 1 ||
    (input.target !== "feeds" &&
      input.target !== "radar" &&
      input.target !== "all")
  )
    return error("INVALID_INPUT", 400);
  const target = input.target;
  const [feeds, radar] = await Promise.all([
    target === "radar"
      ? null
      : !env.THREAT_DB || !enabledFeeds(env).length
        ? ("disabled" as const)
        : refreshFeeds(env, send).catch(() => "error" as const),
    target === "feeds"
      ? null
      : !env.RADAR_TOKEN || !env.REPUTATION
        ? "disabled"
        : refreshRadar(env, send).then(
            () => "ok",
            () => "error",
          ),
  ]);
  const failed =
    (feeds !== null &&
      (typeof feeds === "string" ||
        Object.values(feeds).some((f) => f.status === "error"))) ||
    (radar !== null && radar !== "ok");
  return json({ target, feeds, radar }, failed ? 503 : 200);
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
  const feeds = enabledFeeds(env);
  let googleDiagnostic: string | undefined;
  const [rep, dnsResult, ranking, threatDbResult] = await Promise.all([
    reputation(host, env, send, ctx, memory).catch((error) => {
      if (env.LOCAL_GOOGLE_DIAGNOSTICS === "true")
        googleDiagnostic =
          error instanceof GoogleFailure ? error.code : "LOCAL_ERROR";
      return null;
    }),
    dns(host, env, send),
    radar(host, env),
    lookupHostThreats(env.THREAT_DB, host, Date.now(), feeds),
  ]);
  if (ranking === "LOOKALIKE") warnings.push("RADAR_LOOKALIKE");
  if (dnsResult.status === "FILTERED") warnings.push("DNS_FILTER_SIGNAL");
  const threatDbMatch = threatDbResult.status === "MATCH";
  const feedIssue =
    threatDbResult.status === "UNAVAILABLE"
      ? threatDbResult.feedIssue
      : undefined;
  const intelResult = await intelligence(
    host,
    env,
    send,
    env.LOCAL_PROVIDER_TESTING === "true" ||
      (!rep?.threat && !threatDbMatch && warnings.length > 0),
  );
  const intel = intelResult.status;
  const directRisk =
    intel === "PHISHING" || intel === "MALWARE" || threatDbMatch;
  const reasons = [...warnings];
  if (threatDbResult.status === "MATCH")
    reasons.unshift("THREAT_DB_" + threatDbResult.source.toUpperCase());
  if (intel === "PHISHING" || intel === "MALWARE" || intel === "OTHER_RISK")
    reasons.unshift("CF_" + intel);
  if (dnsResult.status === "INCONCLUSIVE") reasons.push("DNS_INCONCLUSIVE");
  if (threatDbResult.status === "UNAVAILABLE")
    reasons.push("THREAT_DB_UNAVAILABLE");
  if (rep?.threat) reasons.unshift(rep.threat);
  else if (!rep)
    reasons.push(
      env.GOOGLE_API_KEY ? "PROVIDER_UNAVAILABLE" : "PROVIDER_NOT_CONFIGURED",
    );
  else if (!directRisk && threatDbResult.status !== "UNAVAILABLE")
    reasons.push("NO_HOST_MATCH");
  const verdict =
    rep?.threat || directRisk
      ? "HIGH_RISK"
      : warnings.length || intel === "OTHER_RISK"
        ? "SUSPICIOUS"
        : rep &&
            dnsResult.status !== "INCONCLUSIVE" &&
            threatDbResult.status !== "UNAVAILABLE"
          ? "LOW_RISK"
          : "UNABLE_TO_VERIFY";
  const action = {
    HIGH_RISK: "BLOCK",
    SUSPICIOUS: "WARN",
    LOW_RISK: "CONTINUE_CHECKS",
    UNABLE_TO_VERIFY: "HOLD",
  }[verdict];
  // A short code can be retargeted. Only its destination's reputation may be reused.
  const expires = Math.min(
    rep?.expires ?? 0,
    "expires" in threatDbResult ? threatDbResult.expires : Infinity,
  );
  const ttlSeconds =
    !rep ||
    threatDbResult.status === "UNAVAILABLE" ||
    "bitlyCode" in input ||
    warnings.length > 0 ||
    intel === "OTHER_RISK" ||
    verdict === "UNABLE_TO_VERIFY"
      ? 0
      : Math.min(
          dnsResult.status === "DISABLED" ? 900 : dnsResult.ttl,
          Math.max(0, Math.floor((expires - Date.now()) / 1000)),
        );
  return json({
    scope: "HOST_ONLY",
    feedIssue,
    externalFeedsEnabled: feeds.includes("threatfox"),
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
      threatdb: threatDbResult.status,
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

async function checkUrlIntel(input: UrlIntelInput, env: Env, send: Transport) {
  if (isShortener(input.host))
    return unresolved("SHORT_LINK_REQUIRES_RESOLUTION");
  const warnings = [...indicators(input.host)];
  if (input.http) warnings.push("UNENCRYPTED_DESTINATION");
  const intelResult = await urlIntelligence(input.url, input.host, env, send);
  const intel = intelResult.status;
  // Hosted clients receive a bounded category, never provider error bodies,
  // numeric account-specific subcodes or internal configuration details.
  const detail =
    "diagnostic" in intelResult ? intelResult.diagnostic : undefined;
  const reason = detail?.split("_CF_")[0];
  const intelDiagnostic =
    env.LOCAL_PROVIDER_TESTING === "true"
      ? detail
      : intel === "UNAVAILABLE" && reason
        ? /^(HTTP_[45]\d\d|TIMEOUT|NETWORK|INVALID_RESPONSE|DOMAIN_MISMATCH|URL_MISMATCH|INVALID_RISK_LIST|NO_RESULT|API_ERROR)$/.test(
            reason,
          )
          ? reason
          : "LOOKUP_ERROR"
        : undefined;
  const directRisk = intel === "PHISHING" || intel === "MALWARE";
  const reasons = [...warnings];
  if (directRisk || intel === "OTHER_RISK") reasons.unshift("CF_" + intel);
  else if (intel === "DISABLED") reasons.push("CF_URL_INTEL_DISABLED");
  else if (intel === "UNAVAILABLE" || intel === "LIMIT_REACHED")
    reasons.push("PROVIDER_UNAVAILABLE");
  else if (intel === "NO_MATCH") reasons.push("NO_URL_MATCH");
  else reasons.push("CF_URL_INTEL_NO_CLASSIFICATION");
  const verdict = directRisk
    ? "HIGH_RISK"
    : warnings.length || intel === "OTHER_RISK"
      ? "SUSPICIOUS"
      : "UNABLE_TO_VERIFY";
  const action = {
    HIGH_RISK: "BLOCK",
    SUSPICIOUS: "WARN",
    UNABLE_TO_VERIFY: "HOLD",
  }[verdict];
  return json({
    scope: "URL_INTEL",
    domain: input.host,
    verdict,
    action,
    reasons,
    intelDiagnostic,
    ...(env.LOCAL_PROVIDER_TESTING === "true" &&
    "contentCategories" in intelResult &&
    intelResult.contentCategories
      ? { contentCategories: intelResult.contentCategories }
      : {}),
    ttlSeconds: 0,
    evidence: {
      urlIntel: intel,
    },
    reputation: directRisk
      ? "MATCH"
      : intel === "NO_MATCH"
        ? "NO_MATCH"
        : "UNAVAILABLE",
  });
}

export function createWorker(send: Transport) {
  const memory: Cache = new Map();
  return {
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
        const isThreatHashes = url.pathname === "/v1/threat-hashes";
        const isUrlIntel = url.pathname === "/v1/url-intel";
        const isStatus = url.pathname === "/v1/status";
        const isRefresh = url.pathname === "/v1/refresh";
        if (
          !isScan &&
          !isUrlLookup &&
          !isThreatHashes &&
          !isUrlIntel &&
          !isStatus &&
          !isRefresh &&
          url.pathname !== "/v1/check"
        )
          return error("NOT_FOUND", 404);
        if (isStatus) {
          if (req.method !== "GET")
            return error("METHOD_NOT_ALLOWED", 405, { Allow: "GET" });
        } else if (req.method !== "POST")
          return error("METHOD_NOT_ALLOWED", 405, { Allow: "POST" });
        if (!env.LIMITER) return error("NOT_READY", 503);
        const authorization = req.headers.get("authorization");
        let limitKey: string;
        if (env.AUTH_MODE === "local") {
          if (!env.AEGIS_TOKEN || env.AEGIS_TOKEN.length < 32)
            return error("NOT_READY", 503);
          if (!(await authorised(authorization, env.AEGIS_TOKEN)))
            return error("UNAUTHORIZED", 401);
          limitKey = "local";
        } else {
          if (
            env.AUTH_MODE !== "clerk" ||
            !env.CLERK_ISSUER ||
            !env.CLERK_JWT_KEY
          )
            return error("NOT_READY", 503);
          const userId = await clerkUser(authorization, env);
          if (!userId) return error("UNAUTHORIZED", 401);
          if (
            (isStatus || isRefresh) &&
            !env.CLERK_ADMIN_IDS?.split(",").some((id) => id.trim() === userId)
          )
            return error("FORBIDDEN", 403);
          limitKey = "clerk:" + userId;
        }
        if (!(await env.LIMITER.limit({ key: limitKey })).success)
          return error("RATE_LIMITED", 429, { "Retry-After": "60" });
        if (isStatus) {
          const [database, radarInfo, quotas] = await Promise.all([
            getThreatDbHealth(env.THREAT_DB),
            radarMetadata(env),
            (async () => {
              if (!env.PROVIDER_BUDGET) return null;
              try {
                const budget = env.PROVIDER_BUDGET.get(
                  env.PROVIDER_BUDGET.idFromName("aegis-quotas-v1"),
                );
                const res = await budget.fetch(
                  "https://budget.internal/status",
                );
                return res.ok ? await res.json() : null;
              } catch {
                return null;
              }
            })(),
          ]);
          const coverage = feedHealth(
            enabledFeeds(env),
            database.feeds,
            Date.now(),
          );
          const issues: string[] = [];
          if (!env.GOOGLE_API_KEY?.trim()) issues.push("GOOGLE_NOT_CONFIGURED");
          if (!database.healthy && (database.configured || coverage.length))
            issues.push("THREAT_DB_UNAVAILABLE");
          if (coverage.some((feed) => !feed.fresh))
            issues.push("THREAT_FEEDS_UNAVAILABLE");
          if (coverage.some((feed) => feed.failed))
            issues.push("THREAT_FEED_REFRESH_FAILED");
          if (env.RADAR_TOKEN && !radarInfo.fresh)
            issues.push("RADAR_UNAVAILABLE");
          if (
            (env.PROVIDER_BUDGET || env.INTEL_TOKEN || env.SCANNER_TOKEN) &&
            !quotas
          )
            issues.push("BUDGET_UNAVAILABLE");
          return json({
            status: issues.length ? "degraded" : "ok",
            issues,
            database: { ...database, coverage },
            radar: radarInfo,
            quotas,
          });
        }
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
          data = await readJson(req, isUrlIntel || isScan ? 4096 : 1024);
        } catch (e) {
          return e instanceof BodyTooLarge
            ? error("TOO_LARGE", 413)
            : error("INVALID_JSON", 400);
        }
        if (isRefresh) return await manualRefresh(data, env, send);
        if (isThreatHashes) {
          const prefixes = parsePrefixes(data);
          if (!prefixes) return error("INVALID_PREFIXES", 400);
          if (!env.THREAT_DB) return error("PROVIDER_NOT_CONFIGURED", 503);
          try {
            const result = await lookupThreatPrefixes(
              env.THREAT_DB,
              prefixes,
              Date.now(),
              enabledFeeds(env),
            );
            return json(result, result.error ? 503 : 200);
          } catch {
            return error("PROVIDER_UNAVAILABLE", 502);
          }
        }
        if (isUrlIntel) {
          const urlInput = parseUrlIntelInput(data);
          if (!urlInput) return error("INVALID_INPUT", 400);
          return await checkUrlIntel(urlInput, env, send);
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
            THREAT_DB: selected.has("threatdb") ? env.THREAT_DB : undefined,
            ABUSECH_AUTH_KEY: selected.has("threatdb")
              ? env.ABUSECH_AUTH_KEY
              : undefined,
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
