import { readBytes, readJson } from "./input.ts";
import { record } from "./providers.ts";
import type { Env, Transport } from "./providers.ts";
import {
  buildHostIndicator,
  buildUrlIndicator,
  recordFeedStatus,
  upsertIndicators,
  type ThreatIndicator,
  type ThreatSource,
  type ThreatType,
} from "./threat-db.ts";

const URLHAUS_RECENT_URL =
  "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/500/";
const THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/";
const OPENPHISH_DEFAULT_URL = "https://openphish.com/feed.txt";
const PHISHTANK_DEFAULT_URL =
  "https://data.phishtank.com/data/online-valid.json";

const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;

export type FeedRefreshOutcome = {
  status: "ok" | "disabled" | "skipped" | "error";
  count: number;
};

function parseUtcTimestamp(raw: unknown, fallback: number): number {
  if (typeof raw !== "string" || !raw.trim()) return fallback;
  const normalized = raw.trim().replace(" UTC", "Z").replace(" ", "T");
  const ms = Date.parse(normalized);
  return Number.isFinite(ms) ? ms : fallback;
}

function safeHttpsFeedUrl(
  override: string | undefined,
  fallback: string,
): string {
  const candidate = override?.trim();
  if (!candidate) return fallback;
  try {
    const parsed = new URL(candidate);
    return parsed.protocol === "https:" ? parsed.href : fallback;
  } catch {
    return fallback;
  }
}

async function fetchFeed<T>(
  send: Transport,
  url: string,
  init: RequestInit,
  decode: (response: Response) => Promise<T>,
  timeoutMs = 6000,
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await send(url, {
      ...init,
      signal: controller.signal,
      redirect: "manual",
      cache: "no-store",
    });
    if (response.status !== 200) throw Error("HTTP_" + response.status);
    // Keep the deadline active until the entire bounded body has arrived.
    return await decode(response);
  } finally {
    clearTimeout(timer);
  }
}

async function shouldSkipRefresh(
  db: D1Database,
  source: ThreatSource,
  minIntervalMs: number,
  nowMs: number,
  force: boolean,
): Promise<boolean> {
  if (force) return false;
  try {
    const row = await db
      .prepare("SELECT last_attempt_ms, status FROM feed_runs WHERE source = ?")
      .bind(source)
      .first<{ last_attempt_ms: number; status: string }>();
    return (
      row != null &&
      row.status !== "disabled" &&
      typeof row.last_attempt_ms === "number" &&
      row.last_attempt_ms <= nowMs &&
      nowMs - row.last_attempt_ms < minIntervalMs
    );
  } catch {
    return false;
  }
}

async function runFeedSync(
  db: D1Database | undefined,
  source: ThreatSource,
  minIntervalMs: number,
  enabled: boolean,
  disabledReason: string,
  opts: { force?: boolean; nowMs?: number },
  loader: (nowMs: number) => Promise<ThreatIndicator[]>,
): Promise<FeedRefreshOutcome> {
  if (!db) return { status: "disabled", count: 0 };
  const nowMs = opts.nowMs ?? Date.now();
  if (!enabled) {
    await recordFeedStatus(db, source, "disabled", disabledReason, nowMs);
    return { status: "disabled", count: 0 };
  }
  if (
    await shouldSkipRefresh(
      db,
      source,
      minIntervalMs,
      nowMs,
      Boolean(opts.force),
    )
  ) {
    return { status: "skipped", count: 0 };
  }
  try {
    const indicators = await loader(nowMs);
    const count = await upsertIndicators(db, source, indicators, nowMs);
    return { status: "ok", count };
  } catch (err) {
    const code =
      err instanceof Error && /^HTTP_\d+$|^INVALID_RESPONSE$/.test(err.message)
        ? err.message
        : "FETCH_FAILED";
    await recordFeedStatus(db, source, "error", code, nowMs).catch(() => {});
    return { status: "error", count: 0 };
  }
}

function isPhishingTag(tags: unknown, threatType?: unknown): boolean {
  if (
    typeof threatType === "string" &&
    threatType.toLowerCase().includes("phish")
  )
    return true;
  if (!Array.isArray(tags)) return false;
  return tags.some(
    (tag) => typeof tag === "string" && tag.toLowerCase().includes("phish"),
  );
}

/**
 * Refresh the local D1 threat database from abuse.ch URLhaus recent URLs.
 * Requires ABUSECH_AUTH_KEY and respects the 5-minute refresh interval.
 */
export async function refreshUrlhaus(
  env: Env,
  send: Transport,
  opts: { force?: boolean; nowMs?: number } = {},
): Promise<FeedRefreshOutcome> {
  const key = env.ABUSECH_AUTH_KEY?.trim() ?? "";
  return runFeedSync(
    env.THREAT_DB,
    "urlhaus",
    5 * MINUTE_MS,
    Boolean(key),
    "NO_AUTH_KEY",
    opts,
    async (nowMs) => {
      const data = await fetchFeed(
        send,
        URLHAUS_RECENT_URL,
        {
          method: "GET",
          headers: { "Auth-Key": key, Accept: "application/json" },
        },
        (response) => readJson(response, 4194304),
      );
      if (
        !record(data) ||
        data.query_status !== "ok" ||
        !Array.isArray(data.urls) ||
        (data.urls.length > 0 &&
          !data.urls.some((row) => record(row) && typeof row.url === "string"))
      )
        throw Error("INVALID_RESPONSE");
      const indicators: ThreatIndicator[] = [];
      for (const row of data.urls.slice(0, 500)) {
        if (!record(row) || typeof row.url !== "string") continue;
        if (row.url_status === "offline") continue;
        const seen = parseUtcTimestamp(row.date_added, nowMs);
        const threat: ThreatType = isPhishingTag(row.tags, row.threat)
          ? "SOCIAL_ENGINEERING"
          : "MALWARE";
        const entry = await buildUrlIndicator(row.url, threat, {
          confidence: 95,
          firstSeenMs: seen,
          lastSeenMs: nowMs,
          expiresAtMs: nowMs + 24 * HOUR_MS,
        });
        if (entry) indicators.push(entry);
      }
      return indicators;
    },
  );
}

/**
 * Refresh D1 from abuse.ch ThreatFox recent IOCs (URLs and domains).
 * Shares ABUSECH_AUTH_KEY and honors a 15-minute minimum refresh interval.
 */
export async function refreshThreatFox(
  env: Env,
  send: Transport,
  opts: { force?: boolean; nowMs?: number } = {},
): Promise<FeedRefreshOutcome> {
  const key = env.ABUSECH_AUTH_KEY?.trim() ?? "";
  return runFeedSync(
    env.THREAT_DB,
    "threatfox",
    15 * MINUTE_MS,
    Boolean(key),
    "NO_AUTH_KEY",
    opts,
    async (nowMs) => {
      const data = await fetchFeed(
        send,
        THREATFOX_API_URL,
        {
          method: "POST",
          headers: {
            "Auth-Key": key,
            "Content-Type": "application/json",
            Accept: "application/json",
          },
          body: JSON.stringify({ query: "get_iocs", days: 1 }),
        },
        (response) => readJson(response, 4194304),
      );
      if (!record(data) || typeof data.query_status !== "string")
        throw Error("INVALID_RESPONSE");
      if (data.query_status === "no_result") return [];
      if (
        data.query_status !== "ok" ||
        !Array.isArray(data.data) ||
        (data.data.length > 0 &&
          !data.data.some(
            (row) =>
              record(row) &&
              typeof row.ioc === "string" &&
              typeof row.ioc_type === "string",
          ))
      )
        throw Error("INVALID_RESPONSE");
      const indicators: ThreatIndicator[] = [];
      for (const row of data.data.slice(0, 500)) {
        if (
          !record(row) ||
          typeof row.ioc !== "string" ||
          typeof row.ioc_type !== "string"
        )
          continue;
        const confidence =
          typeof row.confidence_level === "number" ? row.confidence_level : 75;
        if (confidence < 50) continue;
        const seen = parseUtcTimestamp(row.first_seen, nowMs);
        const threat: ThreatType = isPhishingTag(row.tags, row.threat_type)
          ? "SOCIAL_ENGINEERING"
          : "MALWARE";
        const meta = {
          confidence,
          firstSeenMs: seen,
          lastSeenMs: nowMs,
          expiresAtMs: nowMs + 48 * HOUR_MS,
        };
        const entry =
          row.ioc_type === "url"
            ? await buildUrlIndicator(row.ioc, threat, meta)
            : row.ioc_type === "domain"
              ? await buildHostIndicator(row.ioc, threat, meta)
              : null;
        if (entry) indicators.push(entry);
      }
      return indicators;
    },
  );
}

/**
 * Refresh D1 from OpenPhish community text feed (opt-in via ENABLE_OPENPHISH=true).
 * Respects a 6-hour minimum refresh interval to match community feed cadence.
 */
export async function refreshOpenPhish(
  env: Env,
  send: Transport,
  opts: { force?: boolean; nowMs?: number } = {},
): Promise<FeedRefreshOutcome> {
  const enabled = env.ENABLE_OPENPHISH === "true";
  const feedUrl = safeHttpsFeedUrl(
    env.OPENPHISH_FEED_URL,
    OPENPHISH_DEFAULT_URL,
  );
  return runFeedSync(
    env.THREAT_DB,
    "openphish",
    6 * HOUR_MS,
    enabled,
    "NOT_ENABLED",
    opts,
    async (nowMs) => {
      const data = await fetchFeed(
        send,
        feedUrl,
        {
          method: "GET",
          headers: { Accept: "text/plain" },
        },
        (response) => readBytes(response, 2097152),
      );
      const raw = new TextDecoder("utf-8", {
        fatal: true,
        ignoreBOM: false,
      }).decode(data);
      const lines = raw.split(/\r?\n/);
      const indicators: ThreatIndicator[] = [];
      for (const line of lines) {
        if (indicators.length >= 1000) break;
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#")) continue;
        const entry = await buildUrlIndicator(trimmed, "SOCIAL_ENGINEERING", {
          confidence: 90,
          firstSeenMs: nowMs,
          lastSeenMs: nowMs,
          expiresAtMs: nowMs + 24 * HOUR_MS,
        });
        if (entry) indicators.push(entry);
      }
      if (!indicators.length) throw Error("INVALID_RESPONSE");
      return indicators;
    },
  );
}

/**
 * Refresh D1 from PhishTank verified online feed (opt-in via ENABLE_PHISHTANK=true
 * or PHISHTANK_APP_KEY). Respects PhishTank's 1-hour update interval.
 */
export async function refreshPhishTank(
  env: Env,
  send: Transport,
  opts: { force?: boolean; nowMs?: number } = {},
): Promise<FeedRefreshOutcome> {
  const appKey = env.PHISHTANK_APP_KEY?.trim();
  const enabled = env.ENABLE_PHISHTANK === "true" || Boolean(appKey);
  const defaultUrl = appKey
    ? `https://data.phishtank.com/data/${encodeURIComponent(appKey)}/online-valid.json`
    : PHISHTANK_DEFAULT_URL;
  const feedUrl = safeHttpsFeedUrl(env.PHISHTANK_FEED_URL, defaultUrl);
  return runFeedSync(
    env.THREAT_DB,
    "phishtank",
    HOUR_MS,
    enabled,
    "NOT_ENABLED",
    opts,
    async (nowMs) => {
      const data = await fetchFeed(
        send,
        feedUrl,
        {
          method: "GET",
          headers: {
            Accept: "application/json",
            "User-Agent": "phishtank/aegis-threat-checker",
          },
        },
        (response) => readJson(response, 8388608),
        8000,
      );
      if (!Array.isArray(data)) throw Error("INVALID_RESPONSE");
      const indicators: ThreatIndicator[] = [];
      for (const row of data) {
        if (indicators.length >= 1000) break;
        if (!record(row) || typeof row.url !== "string") continue;
        if (row.verified !== "yes" || row.online !== "yes") continue;
        const seen = parseUtcTimestamp(row.submission_time, nowMs);
        const entry = await buildUrlIndicator(row.url, "SOCIAL_ENGINEERING", {
          confidence: 95,
          firstSeenMs: seen,
          lastSeenMs: nowMs,
          expiresAtMs: nowMs + 24 * HOUR_MS,
        });
        if (entry) indicators.push(entry);
      }
      if (!indicators.length) throw Error("INVALID_RESPONSE");
      return indicators;
    },
  );
}

export async function refreshThreatFeeds(
  env: Env,
  send: Transport,
  opts: { force?: boolean; nowMs?: number } = {},
) {
  const [urlhaus, threatfox, openphish, phishtank] = await Promise.all([
    refreshUrlhaus(env, send, opts),
    refreshThreatFox(env, send, opts),
    refreshOpenPhish(env, send, opts),
    refreshPhishTank(env, send, opts),
  ]);
  return { urlhaus, threatfox, openphish, phishtank };
}
