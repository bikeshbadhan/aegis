import { parse } from "tldts";
import { feedHealth, type ExternalFeed } from "./feed-health.ts";
import { hostname } from "./input.ts";

export type ThreatSource =
  "urlhaus" | "threatfox" | "openphish" | "phishtank" | "internal";

export type ThreatType = "MALWARE" | "SOCIAL_ENGINEERING" | "UNWANTED_SOFTWARE";

export type ThreatIndicator = {
  indicatorHash: string;
  sbPrefix: string;
  indicatorType: "url" | "host";
  hostHash: string;
  threatType: ThreatType;
  confidence: number;
  firstSeenMs: number;
  lastSeenMs: number;
  expiresAtMs: number;
};

export type FeedStatusRow = {
  source: string;
  lastAttemptMs: number;
  lastSuccessMs: number | null;
  status: "ok" | "error" | "disabled";
  indicatorCount: number;
  errorCode: string | null;
};

const encoder = new TextEncoder();
const base64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const schemaReady = new WeakMap<
  D1Database,
  { version: Promise<2 | 3>; until: number }
>();

const schemaStatements = [
  `CREATE TABLE IF NOT EXISTS threat_indicators (
    indicator_hash TEXT NOT NULL,
    sb_prefix TEXT NOT NULL,
    indicator_type TEXT NOT NULL CHECK (indicator_type IN ('url', 'host')),
    host_hash TEXT NOT NULL,
    source TEXT NOT NULL,
    threat_type TEXT NOT NULL CHECK (
      threat_type IN ('MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE')
    ),
    confidence INTEGER NOT NULL DEFAULT 100,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (indicator_hash, source, indicator_type)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_threat_indicators_prefix_exp
    ON threat_indicators (sb_prefix, expires_at_ms)`,
  `CREATE INDEX IF NOT EXISTS idx_threat_indicators_host_exp
    ON threat_indicators (host_hash, indicator_type, expires_at_ms)`,
  `CREATE INDEX IF NOT EXISTS idx_threat_indicators_source_exp
    ON threat_indicators (source, expires_at_ms)`,
  `CREATE TABLE IF NOT EXISTS feed_runs (
    source TEXT PRIMARY KEY,
    last_attempt_ms INTEGER NOT NULL,
    last_success_ms INTEGER,
    status TEXT NOT NULL CHECK (status IN ('ok', 'error', 'disabled')),
    indicator_count INTEGER NOT NULL DEFAULT 0,
    error_code TEXT
  )`,
  "PRAGMA table_info(threat_indicators)",
];

// Detect the installed version without changing existing tables. An empty
// binding still gets the v2 bootstrap. Schema upgrades require explicit migrations.
async function detectSchema(db: D1Database): Promise<2 | 3> {
  const object = await db
    .prepare("SELECT type FROM sqlite_schema WHERE name='threat_indicators'")
    .first<{ type: string }>();
  if (object?.type === "view") {
    const { results } = await db
      .prepare("PRAGMA table_info(threat_observations)")
      .all<{ name: string; pk: number }>();
    if (
      ["expr_id", "indicator_type", "source"].every((name, i) =>
        results.some((c) => c.name === name && c.pk === i + 1),
      )
    )
      return 3;
    throw Error("THREAT_SCHEMA_UPGRADE_REQUIRED");
  }
  const statements = object ? schemaStatements.slice(-1) : schemaStatements;
  const responses = await db.batch<{ name: string; pk: number }>(
    statements.map((sql) => db.prepare(sql)),
  );
  const columns = responses.at(-1)?.results;
  if (!columns?.some((c) => c.name === "indicator_type" && c.pk === 3))
    throw Error("THREAT_SCHEMA_UPGRADE_REQUIRED");
  return 2;
}

export function ensureThreatSchema(db: D1Database): Promise<2 | 3> {
  const pending = schemaReady.get(db);
  if (pending && pending.until > Date.now()) return pending.version;
  // A live binding can outlast a migration. Recheck after one minute even
  // when the Worker itself hasn't been redeployed.
  const ready = detectSchema(db).catch((error) => {
    schemaReady.delete(db);
    throw error;
  });
  schemaReady.set(db, { version: ready, until: Date.now() + 60_000 });
  return ready;
}

function observations(version: 2 | 3) {
  return version === 3 ? "threat_observations" : "threat_indicators";
}

function lookupRelation(version: 2 | 3) {
  return version === 3
    ? "threat_expressions JOIN threat_observations USING(expr_id)"
    : "threat_indicators";
}

function unescapeBytes(text: string): string {
  for (;;) {
    const next = text.replace(/%([0-9a-f]{2})/gi, (_, hex) =>
      String.fromCharCode(parseInt(hex, 16)),
    );
    if (next === text) return text;
    text = next;
  }
}

function escapeBytes(text: string): string {
  return text.replace(
    /[\x00-\x20#%\x7f-\xff]/g,
    (char) =>
      "%" + char.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0"),
  );
}

/**
 * Canonicalize an HTTP(S) URL into the Safe Browsing URL expression (`host + path + query`)
 * so ingested feed indicators match browser-generated expression hashes identically.
 */
export function canonicalUrlExpression(
  rawUrl: string,
): { expr: string; host: string } | null {
  const trimmed = rawUrl.trim().replace(/[\t\r\n]/g, "");
  if (!trimmed || trimmed.length > 2048 || /[\x00-\x1f\x7f\\]/.test(trimmed))
    return null;
  if (!/^https?:\/\/[^/?#]+/i.test(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  const cleanHost = hostname(
    parsed.hostname.replace(/^\.+|\.+$/g, "").replace(/\.+/g, "."),
  );
  if (!cleanHost) return null;
  const decoded = unescapeBytes(parsed.pathname);
  const segments: string[] = [];
  for (const piece of decoded.split("/")) {
    if (piece === "." || piece === "") continue;
    if (piece === "..") segments.pop();
    else segments.push(piece);
  }
  const slash = segments.length && /\/(?:\.{1,2})?$/.test(decoded) ? "/" : "";
  const path = escapeBytes("/" + segments.join("/") + slash);
  const query = escapeBytes(unescapeBytes(parsed.search));
  return {
    expr: cleanHost + path + query,
    host: cleanHost,
  };
}

export async function sha256Base64(
  text: string,
): Promise<{ prefix: string; full: string }> {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(text)),
  );
  return {
    prefix: base64(digest.subarray(0, 4)),
    full: base64(digest),
  };
}

export async function buildUrlIndicator(
  rawUrl: string,
  threatType: ThreatType,
  opts: {
    confidence?: number;
    firstSeenMs?: number;
    lastSeenMs?: number;
    expiresAtMs: number;
  },
): Promise<ThreatIndicator | null> {
  const canon = canonicalUrlExpression(rawUrl);
  if (!canon) return null;
  const [urlHash, hostHash] = await Promise.all([
    sha256Base64(canon.expr),
    sha256Base64(canon.host),
  ]);
  const now = opts.lastSeenMs ?? Date.now();
  return {
    indicatorHash: urlHash.full,
    sbPrefix: urlHash.prefix,
    indicatorType: "url",
    hostHash: hostHash.full,
    threatType,
    confidence: Math.max(0, Math.min(100, Math.round(opts.confidence ?? 100))),
    firstSeenMs: opts.firstSeenMs ?? now,
    lastSeenMs: now,
    expiresAtMs: opts.expiresAtMs,
  };
}

export async function buildHostIndicator(
  rawHost: string,
  threatType: ThreatType,
  opts: {
    confidence?: number;
    firstSeenMs?: number;
    lastSeenMs?: number;
    expiresAtMs: number;
  },
): Promise<ThreatIndicator | null> {
  const cleanHost = hostname(rawHost.trim());
  if (!cleanHost) return null;
  const [exprHash, hostHash] = await Promise.all([
    sha256Base64(cleanHost + "/"),
    sha256Base64(cleanHost),
  ]);
  const now = opts.lastSeenMs ?? Date.now();
  return {
    indicatorHash: exprHash.full,
    sbPrefix: exprHash.prefix,
    indicatorType: "host",
    hostHash: hostHash.full,
    threatType,
    confidence: Math.max(0, Math.min(100, Math.round(opts.confidence ?? 100))),
    firstSeenMs: opts.firstSeenMs ?? now,
    lastSeenMs: now,
    expiresAtMs: opts.expiresAtMs,
  };
}

// Each bounded batch binds only hashes and source facts. A digest with a
// conflicting host must abort the batch, never silently reassign observations.
async function storeNormalized(
  db: D1Database,
  source: ThreatSource,
  chunk: ThreatIndicator[],
) {
  const rows = JSON.stringify(
    chunk.map((e) => [
      e.indicatorHash,
      e.hostHash,
      e.indicatorType,
      e.threatType,
      e.confidence,
      e.firstSeenMs,
      e.lastSeenMs,
      e.expiresAtMs,
    ]),
  );
  await db.batch([
    db
      .prepare(
        `INSERT INTO threat_hosts(host_hash)
      SELECT DISTINCT json_extract(value,'$[1]') FROM json_each(?) WHERE true
      ON CONFLICT(host_hash) DO NOTHING`,
      )
      .bind(rows),
    db
      .prepare(
        `INSERT INTO threat_expressions(indicator_hash,host_id)
      SELECT json_extract(value,'$[0]'),h.host_id FROM json_each(?)
      JOIN threat_hosts h ON h.host_hash=json_extract(value,'$[1]') WHERE true
      ON CONFLICT(indicator_hash) DO UPDATE SET host_id=NULL
        WHERE host_id<>excluded.host_id`,
      )
      .bind(rows),
    db
      .prepare(
        `INSERT INTO threat_observations
      (expr_id,indicator_type,source,threat_type,confidence,first_seen_ms,last_seen_ms,expires_at_ms)
      SELECT e.expr_id,json_extract(value,'$[2]'),?,json_extract(value,'$[3]'),
        json_extract(value,'$[4]'),json_extract(value,'$[5]'),
        json_extract(value,'$[6]'),json_extract(value,'$[7]')
      FROM json_each(?) JOIN threat_expressions e
        ON e.indicator_hash=json_extract(value,'$[0]') WHERE true
      ON CONFLICT(expr_id,indicator_type,source) DO UPDATE SET
        threat_type=excluded.threat_type,confidence=excluded.confidence,
        last_seen_ms=excluded.last_seen_ms,expires_at_ms=excluded.expires_at_ms`,
      )
      .bind(source, rows),
  ]);
}

/**
 * Upsert normalized hashed indicators for a feed source in D1, prune expired rows for
 * that source, and update feed run metadata.
 */
export async function upsertIndicators(
  db: D1Database,
  source: ThreatSource,
  entries: ThreatIndicator[],
  nowMs = Date.now(),
): Promise<number> {
  const version = await ensureThreatSchema(db);
  // A host and its root URL share a digest but have independent scope and expiry.
  const deduped = new Map<string, ThreatIndicator>();
  for (const entry of entries) {
    if (entry.expiresAtMs <= nowMs) continue;
    const key = entry.indicatorType + ":" + entry.indicatorHash;
    const prev = deduped.get(key);
    if (version === 3 && prev && entry.hostHash !== prev.hostHash)
      throw Error("CONFLICTING_INDICATOR_HOST");
    if (
      !prev ||
      entry.expiresAtMs > prev.expiresAtMs ||
      (entry.expiresAtMs === prev.expiresAtMs &&
        entry.confidence > prev.confidence)
    )
      deduped.set(key, entry);
  }
  const unique = [...deduped.values()];
  const upsertSql = `INSERT INTO threat_indicators (
    indicator_hash, sb_prefix, indicator_type, host_hash, source,
    threat_type, confidence, first_seen_ms, last_seen_ms, expires_at_ms
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(indicator_hash, source, indicator_type) DO UPDATE SET
    sb_prefix = excluded.sb_prefix,
    indicator_type = excluded.indicator_type,
    host_hash = excluded.host_hash,
    threat_type = excluded.threat_type,
    confidence = excluded.confidence,
    last_seen_ms = excluded.last_seen_ms,
    expires_at_ms = excluded.expires_at_ms`;
  const batchSize = 100;
  for (let i = 0; i < unique.length; i += batchSize) {
    const chunk = unique.slice(i, i + batchSize);
    if (version === 3) {
      await storeNormalized(db, source, chunk);
      continue;
    }
    await db.batch(
      chunk.map((item) =>
        db
          .prepare(upsertSql)
          .bind(
            item.indicatorHash,
            item.sbPrefix,
            item.indicatorType,
            item.hostHash,
            source,
            item.threatType,
            item.confidence,
            item.firstSeenMs,
            item.lastSeenMs,
            item.expiresAtMs,
          ),
      ),
    );
  }
  await db
    .prepare(
      `DELETE FROM ${observations(version)} WHERE source = ? AND expires_at_ms <= ?`,
    )
    .bind(source, nowMs)
    .run();
  const countRow = await db
    .prepare(
      `SELECT COUNT(*) AS total FROM ${observations(version)} WHERE source = ? AND expires_at_ms > ?`,
    )
    .bind(source, nowMs)
    .first<{ total: number }>();
  const total = Number(countRow?.total ?? 0);
  await db
    .prepare(
      `INSERT INTO feed_runs (source, last_attempt_ms, last_success_ms, status, indicator_count, error_code)
       VALUES (?, ?, ?, 'ok', ?, NULL)
       ON CONFLICT(source) DO UPDATE SET
         last_attempt_ms = excluded.last_attempt_ms,
         last_success_ms = excluded.last_success_ms,
         status = 'ok',
         indicator_count = excluded.indicator_count,
         error_code = NULL`,
    )
    .bind(source, nowMs, nowMs, total)
    .run();
  return total;
}

export async function recordFeedStatus(
  db: D1Database,
  source: ThreatSource,
  status: "error" | "disabled",
  errorCode: string | null = null,
  nowMs = Date.now(),
): Promise<void> {
  const version = await ensureThreatSchema(db);
  const countRow = await db
    .prepare(
      `SELECT COUNT(*) AS total FROM ${observations(version)} WHERE source = ? AND expires_at_ms > ?`,
    )
    .bind(source, nowMs)
    .first<{ total: number }>();
  const total = Number(countRow?.total ?? 0);
  await db
    .prepare(
      `INSERT INTO feed_runs (source, last_attempt_ms, last_success_ms, status, indicator_count, error_code)
       VALUES (?, ?, NULL, ?, ?, ?)
       ON CONFLICT(source) DO UPDATE SET
         last_attempt_ms = excluded.last_attempt_ms,
         status = excluded.status,
         indicator_count = excluded.indicator_count,
         error_code = excluded.error_code`,
    )
    .bind(source, nowMs, status, total, errorCode)
    .run();
}

function hostHierarchy(host: string): string[] {
  const registered = parse(host, { allowPrivateDomains: true }).domain;
  const parts = host.split(".");
  const names = new Set([host]);
  for (let n = Math.min(5, parts.length); n >= 2; n--) {
    const candidate = parts.slice(-n).join(".");
    names.add(candidate);
    if (registered && candidate === registered) break;
  }
  return [...names];
}

// A failed refresh can still leave a usable last successful snapshot.
async function coverage(
  db: D1Database,
  sources: ExternalFeed[],
  nowMs: number,
) {
  if (!sources.length) return { expires: Infinity, issue: undefined };
  const runs = await readFeedRuns(db);
  const health = feedHealth(sources, runs, nowMs);
  const expires = Math.min(...health.map((feed) => feed.freshUntilMs));
  const pending = sources.some(
    (source) =>
      !runs.some((run) => run.source === source && run.status !== "disabled"),
  );
  const issue = pending
    ? ("PENDING" as const)
    : health.some((feed) => !feed.fresh && feed.failed)
      ? ("FAILED" as const)
      : expires <= nowMs
        ? ("STALE" as const)
        : undefined;
  return { expires, issue };
}

export type HostThreatResult =
  | { status: "DISABLED" }
  | { status: "NO_MATCH"; expires: number }
  | { status: "UNAVAILABLE"; feedIssue?: "PENDING" | "FAILED" | "STALE" }
  | {
      status: "MATCH";
      threat: ThreatType;
      source: ThreatSource;
      expires: number;
    };

/** Check host-level indicators (including registrable parent suffixes) in D1. */
export async function lookupHostThreats(
  db: D1Database | undefined,
  host: string,
  nowMs = Date.now(),
  sources: ExternalFeed[] = [],
): Promise<HostThreatResult> {
  const hostFeeds = sources.filter((source) => source === "threatfox");
  if (!db) return { status: hostFeeds.length ? "UNAVAILABLE" : "DISABLED" };
  try {
    const version = await ensureThreatSchema(db);
    const names = hostHierarchy(host);
    const hashes = await Promise.all(
      // Host indicators are always SHA256(host + "/"). Probe the unique
      // expression index directly to avoid scanning all URLs on shared hosts.
      names.map(
        async (name) =>
          (await sha256Base64(version === 3 ? name + "/" : name)).full,
      ),
    );
    const placeholders = hashes.map(() => "?").join(", ");
    const row = await db
      .prepare(
        `SELECT threat_type, source, expires_at_ms FROM ${lookupRelation(version)}
         WHERE indicator_type = 'host'
           AND ${version === 3 ? "indicator_hash" : "host_hash"} IN (${placeholders})
           AND expires_at_ms > ?
         ORDER BY confidence DESC, last_seen_ms DESC
         LIMIT 1`,
      )
      .bind(...hashes, nowMs)
      .first<{
        threat_type: ThreatType;
        source: ThreatSource;
        expires_at_ms: number;
      }>();
    if (row)
      return {
        status: "MATCH",
        threat: row.threat_type,
        source: row.source,
        expires: row.expires_at_ms,
      };
    const { expires, issue } = await coverage(db, hostFeeds, nowMs);
    return expires > nowMs
      ? { status: "NO_MATCH", expires }
      : { status: "UNAVAILABLE", feedIssue: issue };
  } catch {
    return { status: "UNAVAILABLE" };
  }
}

export async function lookupThreatPrefixes(
  db: D1Database,
  prefixes: string[],
  nowMs = Date.now(),
  sources: ExternalFeed[] = [],
) {
  const version = await ensureThreatSchema(db);
  const placeholders = prefixes.map(() => "?").join(", ");
  const { results } = await db
    .prepare(
      `SELECT indicator_hash AS full, threat_type AS threat, source, expires_at_ms
       FROM ${lookupRelation(version)}
       WHERE sb_prefix IN (${placeholders})
         AND expires_at_ms > ?
       ORDER BY confidence DESC, last_seen_ms DESC
       LIMIT 1025`,
    )
    .bind(...prefixes, nowMs)
    .all<{
      full: string;
      threat: ThreatType;
      source: ThreatSource;
      expires_at_ms: number;
    }>();
  // Returning a truncated bucket could hide the only exact match.
  if (!Array.isArray(results) || results.length > 1024)
    throw Error("INCOMPLETE_BUCKET");
  const { expires: freshUntil, issue } = await coverage(db, sources, nowMs);
  const expires = Math.min(
    freshUntil,
    ...results.map((row) => row.expires_at_ms),
  );
  const remaining = expires - nowMs;
  return {
    ...(remaining <= 0 ? { error: "THREAT_FEEDS_UNAVAILABLE" } : {}),
    feedIssue: issue,
    scope: "THREAT_DB_HASHES" as const,
    externalFeedsEnabled: sources.length > 0,
    prefixCount: prefixes.length,
    matches: results.map((row) => ({
      full: row.full,
      threat: row.threat,
      source: row.source,
    })),
    ttlSeconds: Math.max(0, Math.min(300, Math.floor(remaining / 1000))),
  };
}

async function readFeedRuns(db: D1Database): Promise<FeedStatusRow[]> {
  const { results } = await db
    .prepare(
      `SELECT source, last_attempt_ms AS lastAttemptMs, last_success_ms AS lastSuccessMs,
            status, indicator_count AS indicatorCount, error_code AS errorCode
     FROM feed_runs ORDER BY source ASC`,
    )
    .all<FeedStatusRow>();
  return results;
}

export async function getThreatDbHealth(
  db: D1Database | undefined,
  nowMs = Date.now(),
) {
  if (!db) {
    return {
      configured: false,
      healthy: false,
      totalIndicators: 0,
      feeds: [] as FeedStatusRow[],
    };
  }
  try {
    const version = await ensureThreatSchema(db);
    const [counts, feeds] = await Promise.all([
      db
        .prepare(
          `SELECT source, COUNT(*) AS total FROM ${observations(version)} WHERE expires_at_ms > ? GROUP BY source`,
        )
        .bind(nowMs)
        .all<{ source: string; total: number }>(),
      readFeedRuns(db),
    ]);
    const active = new Map(
      counts.results.map((row) => [row.source, row.total]),
    );
    return {
      configured: true,
      healthy: true,
      totalIndicators: counts.results.reduce((sum, row) => sum + row.total, 0),
      feeds: feeds.map((row) => ({
        ...row,
        indicatorCount: active.get(row.source) ?? 0,
      })),
    };
  } catch {
    return {
      configured: true,
      healthy: false,
      totalIndicators: 0,
      feeds: [] as FeedStatusRow[],
    };
  }
}

/** Add an internal AEGIS-specific URL or host finding directly to D1 without storing raw indicators. */
export async function addInternalIndicator(
  db: D1Database,
  entry:
    | {
        url: string;
        threatType: ThreatType;
        ttlSeconds?: number;
        confidence?: number;
      }
    | {
        host: string;
        threatType: ThreatType;
        ttlSeconds?: number;
        confidence?: number;
      },
  nowMs = Date.now(),
): Promise<boolean> {
  const ttlMs = Math.max(60, entry.ttlSeconds ?? 7 * 24 * 3600) * 1000;
  const opts = {
    confidence: entry.confidence ?? 100,
    firstSeenMs: nowMs,
    lastSeenMs: nowMs,
    expiresAtMs: nowMs + ttlMs,
  };
  const indicator =
    "url" in entry
      ? await buildUrlIndicator(entry.url, entry.threatType, opts)
      : await buildHostIndicator(entry.host, entry.threatType, opts);
  if (!indicator) return false;
  await upsertIndicators(db, "internal", [indicator], nowMs);
  return true;
}
