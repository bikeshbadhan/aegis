import { decodeSearchHashes } from "./google-protobuf.ts";
import { hostname, readBytes, readJson } from "./input.ts";

export type Transport = (url: string, init: RequestInit) => Promise<Response>;
export interface Env {
  AUTH_MODE?: string;
  CLERK_JWT_KEY?: string;
  CLERK_ISSUER?: string;
  CLERK_AUTHORIZED_PARTY?: string;
  CLERK_ADMIN_IDS?: string;
  AEGIS_TOKEN?: string;
  GOOGLE_API_KEY?: string;
  LOCAL_GOOGLE_DIAGNOSTICS?: string;
  LOCAL_PROVIDER_TESTING?: string;
  BITLY_TOKEN?: string;
  LIMITER: RateLimit;
  REPUTATION?: KVNamespace;
  CACHE_SECRET?: string;
  ENABLE_GOOGLE_KV?: string;
  SCANNER_TOKEN?: string;
  SCANNER_ACCOUNT_ID?: string;
  SCAN_MONTHLY_LIMIT?: string;
  ENABLE_DNS?: string;
  RADAR_TOKEN?: string;
  INTEL_TOKEN?: string;
  INTEL_ACCOUNT_ID?: string;
  INTEL_MONTHLY_LIMIT?: string;
  PROVIDER_BUDGET?: DurableObjectNamespace;
  THREAT_DB?: D1Database;
  ABUSECH_AUTH_KEY?: string;
  ENABLE_OPENPHISH?: string;
  OPENPHISH_FEED_URL?: string;
  ENABLE_PHISHTANK?: string;
  PHISHTANK_APP_KEY?: string;
  PHISHTANK_FEED_URL?: string;
}

// Only fixed categories can cross the local UI boundary. Provider messages,
// request URLs, error metadata and raw exceptions may contain credentials.
export class GoogleFailure extends Error {
  readonly code: string;
  constructor(code: string) {
    super("Google lookup failed");
    this.code = code;
  }
}

const googleReasons = new Set([
  "API_KEY_INVALID",
  "API_KEY_EXPIRED",
  "SERVICE_DISABLED",
  "API_KEY_SERVICE_BLOCKED",
  "API_KEY_IP_ADDRESS_BLOCKED",
  "API_KEY_HTTP_REFERRER_BLOCKED",
  "API_KEY_ANDROID_APP_BLOCKED",
  "API_KEY_IOS_APP_BLOCKED",
  "RATE_LIMIT_EXCEEDED",
  "QUOTA_EXCEEDED",
]);

async function googleError(response: Response) {
  const status = response.status;
  if (status === 400 || status === 401 || status === 403 || status === 429) {
    const body = await readJson(response, 16384).catch(() => null);
    if (
      record(body) &&
      record(body.error) &&
      Array.isArray(body.error.details)
    ) {
      for (const detail of body.error.details) {
        if (
          record(detail) &&
          typeof detail.reason === "string" &&
          googleReasons.has(detail.reason)
        )
          return new GoogleFailure(detail.reason);
      }
    }
  }
  return new GoogleFailure("HTTP_" + status);
}

export class IntelFailure extends Error {
  readonly diagnostic: string;
  constructor(diagnostic: string) {
    super("Cloudflare lookup failed");
    this.diagnostic = diagnostic;
  }
}

// Never forward Cloudflare error text, metadata, or account identifiers.
export function intelErrorCode(data: unknown) {
  if (!record(data) || !Array.isArray(data.errors)) return "";
  const first = data.errors[0];
  if (!record(first)) return "";
  const code = first.code;
  return typeof code === "number" &&
    Number.isInteger(code) &&
    code > 0 &&
    code <= 999999
    ? "_CF_" + code
    : "";
}

export async function request(
  send: Transport,
  url: string,
  init: RequestInit,
  diagnostic: "google" | "intel" | false = false,
  decode: (response: Response) => Promise<unknown> = (response) =>
    readJson(response, 65536),
) {
  const abort = new AbortController();
  // Give the local emulator more time for a cold DNS/TLS connection.
  const timeout = setTimeout(() => abort.abort(), diagnostic ? 6000 : 2500);
  let received = false;
  try {
    const response = await send(url, {
      ...init,
      signal: abort.signal,
      redirect: "manual",
      cache: "no-store",
    });
    received = true;
    if (response.status !== 200) {
      if (diagnostic === "google") throw await googleError(response);
      if (diagnostic === "intel") {
        const data = await readJson(response, 16384).catch(() => null);
        throw new IntelFailure(
          "HTTP_" + response.status + intelErrorCode(data),
        );
      }
      throw new Error();
    }
    return await decode(response);
  } catch (error) {
    if (
      !diagnostic ||
      error instanceof GoogleFailure ||
      error instanceof IntelFailure
    )
      throw error;
    const reason = abort.signal.aborted
      ? "TIMEOUT"
      : received
        ? "INVALID_RESPONSE"
        : "NETWORK";
    throw diagnostic === "intel"
      ? new IntelFailure(reason)
      : new GoogleFailure(reason);
  } finally {
    clearTimeout(timeout);
  }
}

export function record(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && !!v && !Array.isArray(v);
}

// The long URL never becomes a fetch target, cache key, response body or log entry.
export async function expand(code: string, token: string, send: Transport) {
  const data = await request(send, "https://api-ssl.bitly.com/v4/expand", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + token,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ bitlink_id: "bit.ly/" + code }),
  });
  if (
    !record(data) ||
    typeof data.long_url !== "string" ||
    !/^https?:\/\//i.test(data.long_url) ||
    /[\s\\]/.test(data.long_url)
  )
    throw new Error();
  const url = new URL(data.long_url);
  const host = hostname(url.hostname);
  if (!host || url.username || url.password || url.port) throw new Error();
  return { host, http: url.protocol === "http:" };
}

const encoder = new TextEncoder();
const base64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
export async function hashes(host: string) {
  // Safe Browsing host suffixes, root path only. No path-specific claims.
  const parts = host.split(".");
  const names = new Set([host]);
  for (let n = Math.min(5, parts.length - 1); n >= 2; n--)
    names.add(parts.slice(-n).join("."));
  return Promise.all(
    [...names].map(async (name) => {
      const digest = new Uint8Array(
        await crypto.subtle.digest("SHA-256", encoder.encode(name + "/")),
      );
      return { prefix: base64(digest.subarray(0, 4)), full: base64(digest) };
    }),
  );
}

const threats = [
  "MALWARE",
  "SOCIAL_ENGINEERING",
  "UNWANTED_SOFTWARE",
  "POTENTIALLY_HARMFUL_APPLICATION",
];
type Match = { full: string; threat: string };
type Entry = { matches: Match[]; expires: number };
export type Cache = Map<string, Entry>;

function prefixOf(full: string) {
  const bytes = atob(full);
  if (bytes.length !== 32 || btoa(bytes) !== full) throw new Error();
  return btoa(bytes.slice(0, 4));
}

function validEntry(obj: unknown, prefix: string): obj is Entry {
  return (
    record(obj) &&
    Array.isArray(obj.matches) &&
    typeof obj.expires === "number" &&
    obj.expires > Date.now() &&
    obj.matches.every(
      (m) =>
        record(m) &&
        typeof m.full === "string" &&
        prefixOf(m.full) === prefix &&
        typeof m.threat === "string" &&
        threats.includes(m.threat),
    )
  );
}

// Cache prefix responses including empty matches, then compare full digest bytes locally.
async function google(
  prefixes: string[],
  apiKey: string,
  send: Transport,
  diagnostics: boolean,
) {
  const api = new URL("https://safebrowsing.googleapis.com/v5/hashes:search");
  for (const prefix of prefixes)
    api.searchParams.append("hashPrefixes", prefix);
  const data = await request(
    send,
    api.href,
    {
      method: "GET",
      headers: { "X-Goog-Api-Key": apiKey },
    },
    diagnostics ? "google" : false,
    async (response) => {
      const type = response.headers
        .get("content-type")
        ?.split(";")[0]
        ?.trim()
        .toLowerCase();
      if (type === "application/x-protobuf" || type === "application/protobuf")
        return decodeSearchHashes(await readBytes(response, 65536));
      return readJson(response, 65536);
    },
  );
  try {
    return parseGoogleResponse(prefixes, data);
  } catch {
    throw new GoogleFailure("INVALID_RESPONSE");
  }
}

function parseGoogleResponse(prefixes: string[], data: unknown) {
  if (
    !record(data) ||
    typeof data.cacheDuration !== "string" ||
    !/^\d{1,12}(?:\.\d{1,9})?s$/.test(data.cacheDuration)
  )
    throw new Error();
  const expires =
    Date.now() + Math.floor(Number(data.cacheDuration.slice(0, -1)) * 1000);
  const entries = data.fullHashes === undefined ? [] : data.fullHashes;
  if (!Array.isArray(entries)) throw new Error();
  const result = new Map<string, Entry>();
  for (const prefix of prefixes) result.set(prefix, { matches: [], expires });
  for (const item of entries) {
    if (
      !record(item) ||
      typeof item.fullHash !== "string" ||
      !Array.isArray(item.fullHashDetails) ||
      !item.fullHashDetails.length
    )
      throw new Error();
    const bucket = result.get(prefixOf(item.fullHash));
    if (!bucket) throw new Error();
    for (const detail of item.fullHashDetails) {
      if (!record(detail) || typeof detail.threatType !== "string")
        throw new Error();
      const attrs = detail.attributes === undefined ? [] : detail.attributes;
      if (!Array.isArray(attrs)) throw new Error();
      // Unknown details and non-enforcing attributes are excluded from top-level decisions.
      if (!attrs.length && threats.includes(detail.threatType))
        bucket.matches.push({ full: item.fullHash, threat: detail.threatType });
    }
  }
  return result;
}

async function cacheKey(prefix: string, secret: string) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const digest = await crypto.subtle.sign("HMAC", key, encoder.encode(prefix));
  return (
    "v1:" +
    [...new Uint8Array(digest)]
      .map((n) => n.toString(16).padStart(2, "0"))
      .join("")
  );
}

function remember(memory: Cache, prefix: string, entry: Entry) {
  if (memory.size >= 512) memory.delete(memory.keys().next().value!);
  memory.set(prefix, entry);
}

// The client keeps the exact URL and full digests. Return every enforcing
// candidate in the requested buckets, never a verdict based on a prefix.
export async function urlCandidates(
  prefixes: string[],
  apiKey: string,
  send: Transport,
  memory: Cache,
  diagnostic: boolean,
) {
  const results: Cache = new Map();
  for (const prefix of prefixes) {
    const hit = memory.get(prefix);
    if (hit && hit.expires > Date.now()) results.set(prefix, hit);
  }
  const missing = prefixes.filter((prefix) => !results.has(prefix));
  if (missing.length) {
    const fresh = await google(missing, apiKey, send, diagnostic);
    for (const entry of results.values())
      if (entry.expires <= Date.now()) throw new Error();
    for (const [prefix, entry] of fresh) {
      remember(memory, prefix, entry);
      results.set(prefix, entry);
    }
  }
  const entries = [...results.values()];
  if (
    entries.length !== prefixes.length ||
    entries.reduce((sum, entry) => sum + entry.matches.length, 0) > 1024
  )
    throw new Error();
  return {
    scope: "URL_HASHES",
    prefixCount: prefixes.length,
    matches: entries.flatMap((entry) => entry.matches),
    ttlSeconds: Math.max(
      0,
      Math.min(
        900,
        Math.floor(
          (Math.min(...entries.map((entry) => entry.expires)) - Date.now()) /
            1000,
        ),
      ),
    ),
  };
}

export async function reputation(
  host: string,
  env: Env,
  send: Transport,
  ctx: ExecutionContext,
  memory: Cache,
) {
  if (!env.GOOGLE_API_KEY) return null;
  const checks = await hashes(host);
  // Up to five independent prefix writes per cold hostname can exhaust
  // the account-wide KV allowance. Keep the bounded memory cache by default.
  const kv = env.ENABLE_GOOGLE_KV === "true" ? env.REPUTATION : undefined;
  const keys = new Map<string, string>();
  const results: Cache = new Map();
  const prefixes = [...new Set(checks.map((c) => c.prefix))];
  await Promise.all(
    prefixes.map(async (prefix) => {
      const hit = memory.get(prefix);
      if (hit && hit.expires > Date.now()) {
        results.set(prefix, hit);
        return;
      }
      memory.delete(prefix);
      if (!kv || !env.CACHE_SECRET || env.CACHE_SECRET.length < 32) return;
      try {
        const key = await cacheKey(prefix, env.CACHE_SECRET);
        keys.set(prefix, key);
        const stored = await kv.get(key, "json");
        if (validEntry(stored, prefix)) {
          results.set(prefix, stored);
          remember(memory, prefix, stored);
        }
      } catch {
        /* Ignore cache outages and corrupted entries. */
      }
    }),
  );
  const match = () => {
    for (const { prefix, full } of checks) {
      const entry = results.get(prefix);
      const found = entry?.matches.find((m) => m.full === full);
      if (entry && found)
        return { threat: found.threat, expires: entry.expires };
    }
    return null;
  };
  const cachedThreat = match();
  if (cachedThreat) return cachedThreat;

  const missing = prefixes.filter((p) => !results.has(p));
  if (missing.length) {
    const fresh = await google(
      missing,
      env.GOOGLE_API_KEY,
      send,
      env.LOCAL_GOOGLE_DIAGNOSTICS === "true",
    );
    for (const [prefix, entry] of fresh) {
      results.set(prefix, entry);
      remember(memory, prefix, entry);
      const key = keys.get(prefix);
      const ttl = Math.floor((entry.expires - Date.now()) / 1000);
      if (kv && key && ttl >= 60)
        ctx.waitUntil(
          kv
            .put(key, JSON.stringify(entry), { expirationTtl: ttl })
            .catch(() => {}),
        );
    }
  }
  const expires = Math.min(...[...results.values()].map((e) => e.expires));
  // Never issue a low-risk result if a previously cached prefix expired during this lookup.
  if (
    prefixes.some(
      (p) => !missing.includes(p) && results.get(p)!.expires <= Date.now(),
    )
  )
    return match();
  return match() ?? { threat: null, expires };
}
