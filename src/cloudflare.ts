import { parse } from "tldts";
import { hostname } from "./input.ts";
import { refreshThreatFeeds } from "./feeds.ts";
import { request, record, IntelFailure, intelErrorCode } from "./providers.ts";
import type { Env, Transport } from "./providers.ts";

const cf = "https://api.cloudflare.com/client/v4/";
const radarKey = "radar:popular:v2";
const maxAge = 48 * 3600 * 1000;

// Cache only the public list, never the requested hostname or an in-flight
// request from another Worker invocation. Recheck source expiry on every use.
const radarSnapshots = new WeakMap<
  KVNamespace,
  { value: unknown; until: number }
>();
async function readRadar(kv: KVNamespace) {
  const cached = radarSnapshots.get(kv);
  if (cached && cached.until > Date.now()) return cached.value;
  const value: unknown = await kv.get(radarKey, "json");
  radarSnapshots.set(kv, {
    value,
    until: Date.now() + (value ? 300_000 : 60_000),
  });
  return value;
}

// Only this job contacts Radar. No client input goes into its global ranking request.
export async function refreshRadar(env: Env, send: Transport) {
  if (!env.REPUTATION || !env.RADAR_TOKEN) return;
  const data = await request(
    send,
    cf + "radar/ranking/top?rankingType=POPULAR&limit=100",
    {
      method: "GET",
      headers: { Authorization: "Bearer " + env.RADAR_TOKEN },
    },
  );
  if (
    !record(data) ||
    data.success !== true ||
    !record(data.result) ||
    !Array.isArray(data.result.top_0)
  )
    throw Error("Radar feed unavailable");
  const domains = new Set<string>();
  for (const row of data.result.top_0.slice(0, 100)) {
    if (!record(row)) continue;
    const h = hostname(row.domain);
    if (h) domains.add(h);
  }
  // Preserve a usable prior snapshot after a truncated or malformed refresh.
  if (domains.size < 10) throw Error("Incomplete Radar feed");
  await env.REPUTATION.put(
    radarKey,
    JSON.stringify({ updated: Date.now(), domains: [...domains] }),
    { expirationTtl: maxAge / 1000 },
  );
  radarSnapshots.delete(env.REPUTATION);
}

function label(host: string) {
  return parse(host, { allowPrivateDomains: true }).domainWithoutSuffix ?? "";
}
export async function radar(host: string, env: Env) {
  if (!env.RADAR_TOKEN || !env.REPUTATION) return "DISABLED";
  try {
    const data = await readRadar(env.REPUTATION);
    if (
      !record(data) ||
      !Array.isArray(data.domains) ||
      typeof data.updated !== "number" ||
      data.updated > Date.now() ||
      Date.now() - data.updated >= maxAge ||
      !data.domains.length ||
      data.domains.length > 100 ||
      !data.domains.every((h) => typeof h === "string")
    )
      return "UNAVAILABLE";
    if (data.domains.includes(host)) return "LISTED";
    const name = label(host);
    const folded = name
      .replaceAll("0", "o")
      .replaceAll("1", "l")
      .replaceAll("3", "e")
      .replaceAll("5", "s")
      .replaceAll("-", "");
    if (
      name !== folded &&
      /^[a-z]{5,}$/.test(folded) &&
      data.domains.some((h) => label(h) === folded)
    )
      return "LOOKALIKE";
    return "UNLISTED";
  } catch {
    return "UNAVAILABLE";
  }
}

export async function radarMetadata(env: Env) {
  const configured = Boolean(env.RADAR_TOKEN && env.REPUTATION);
  if (!configured || !env.REPUTATION)
    return { configured, fresh: false, updatedMs: null, domainCount: 0 };
  try {
    const data: unknown = await env.REPUTATION.get(radarKey, "json");
    if (
      !record(data) ||
      !Array.isArray(data.domains) ||
      typeof data.updated !== "number"
    )
      return { configured, fresh: false, updatedMs: null, domainCount: 0 };
    const fresh =
      data.updated <= Date.now() &&
      Date.now() - data.updated < maxAge &&
      data.domains.length > 0;
    return {
      configured,
      fresh,
      updatedMs: data.updated,
      domainCount: data.domains.length,
    };
  } catch {
    return { configured, fresh: false, updatedMs: null, domainCount: 0 };
  }
}

// A direct 0.0.0.0 DNS record can also be published by the owner. Check the
// unfiltered resolver before attributing a filtered answer to Cloudflare.
async function query(host: string, filtered: boolean, send: Transport) {
  const origin = filtered
    ? "https://security.cloudflare-dns.com"
    : "https://cloudflare-dns.com";
  const data = await request(
    send,
    origin + "/dns-query?name=" + encodeURIComponent(host) + "&type=A",
    {
      method: "GET",
      headers: { Accept: "application/dns-json" },
    },
  );
  if (
    !record(data) ||
    data.Status !== 0 ||
    data.TC === true ||
    !Array.isArray(data.Question) ||
    data.Question.length !== 1 ||
    !record(data.Question[0]) ||
    data.Question[0].type !== 1 ||
    typeof data.Question[0].name !== "string" ||
    data.Question[0].name.toLowerCase().replace(/\.$/, "") !== host ||
    !Array.isArray(data.Answer)
  )
    throw Error();
  const answers = data.Answer.filter((a) => record(a) && a.type === 1);
  if (!answers.length) throw Error();
  let ttl = 300;
  for (const a of answers) {
    if (
      typeof a.data !== "string" ||
      !/^(?:\d{1,3}\.){3}\d{1,3}$/.test(a.data) ||
      a.data.split(".").some((v: string) => Number(v) > 255) ||
      !Number.isInteger(a.TTL) ||
      a.TTL < 0
    )
      throw Error();
    ttl = Math.min(ttl, a.TTL);
  }
  return { zero: answers.some((a) => a.data === "0.0.0.0"), ttl };
}
export async function dns(host: string, env: Env, send: Transport) {
  if (env.ENABLE_DNS !== "true") return { status: "DISABLED", ttl: 0 };
  try {
    const filtered = await query(host, true, send);
    if (!filtered.zero)
      return { status: "NO_FILTER_SIGNAL", ttl: filtered.ttl };
    const reference = await query(host, false, send);
    if (!reference.zero) return { status: "FILTERED", ttl: 0 };
  } catch {
    /* An outage or ambiguous result is never clearance. */
  }
  return { status: "INCONCLUSIVE", ttl: 0 };
}

// The quota object and the feed refresh object have separate IDs and state.
// Neither receives submitted domains, identities, or credentials in requests.
export class ProviderBudget {
  env: Env;
  refreshing?: ReturnType<typeof refreshThreatFeeds>;
  scanCap: number;
  state: DurableObjectState;
  cap: number;
  constructor(state: DurableObjectState, env: Env) {
    this.state = state;
    this.env = env;
    const limit = Number(env.SCAN_MONTHLY_LIMIT ?? "100");
    this.scanCap =
      Number.isInteger(limit) && limit > 0 ? Math.min(limit, 5000) : 0;
    const configured = Number(env.INTEL_MONTHLY_LIMIT ?? "60");
    this.cap =
      Number.isInteger(configured) && configured > 0
        ? Math.min(configured, 100)
        : 0;
  }
  async fetch(req: Request) {
    const path = new URL(req.url).pathname;
    if (req.method === "POST" && path === "/refresh-feeds") {
      // Coalesce simultaneous operator requests. Keep ingestion work
      // outside the foreground HTTP handler and the quota object's queue.
      this.refreshing ??= refreshThreatFeeds(this.env, (url, init) =>
        fetch(url, init),
      ).finally(() => {
        this.refreshing = undefined;
      });
      return Response.json(await this.refreshing);
    }
    const month = new Date().toISOString().slice(0, 7);
    if (req.method === "GET" && path === "/status") {
      const [intelRow, scanRow] = await Promise.all([
        this.state.storage.get<{ month: string; count: number; last: number }>(
          "intel",
        ),
        this.state.storage.get<{ month: string; count: number; last: number }>(
          "public",
        ),
      ]);
      return Response.json({
        month,
        intel: {
          used: intelRow?.month === month ? intelRow.count : 0,
          limit: this.cap,
        },
        scanner: {
          used: scanRow?.month === month ? scanRow.count : 0,
          limit: this.scanCap,
        },
      });
    }
    if (
      req.method !== "POST" ||
      !["/reserve", "/submit", "/poll"].includes(path)
    )
      return new Response(null, { status: 400 });
    const scan = path !== "/reserve";
    const key = scan ? "public" : "intel";
    const ok = await this.state.storage.transaction(async (tx) => {
      const current = await tx.get<{
        month: string;
        count: number;
        last: number;
      }>(key);
      if (scan && current && Date.now() - current.last < 10000) return false;
      const count = current?.month === month ? current.count : 0;
      const next = count + (path === "/poll" ? 0 : 1);
      if (next > (scan ? this.scanCap : this.cap)) return false;
      await tx.put(key, { month, count: next, last: Date.now() });
      return true;
    });
    return new Response(null, { status: ok ? 204 : 429 });
  }
}

type IntelReservation =
  | { ok: true; token: string; accountId: string }
  | { ok: false; result: { status: string; diagnostic?: string } };

async function reserveIntelSlot(env: Env): Promise<IntelReservation> {
  const unavailable = (diagnostic: string) => ({
    ok: false as const,
    result: { status: "UNAVAILABLE", diagnostic },
  });
  if (!env.INTEL_TOKEN) return { ok: false, result: { status: "DISABLED" } };
  if (!env.INTEL_ACCOUNT_ID || !/^[a-f0-9]{32}$/i.test(env.INTEL_ACCOUNT_ID))
    return unavailable("INVALID_ACCOUNT");
  if (!env.PROVIDER_BUDGET) return unavailable("NO_BUDGET_BINDING");
  try {
    const ns = env.PROVIDER_BUDGET;
    const budget = ns.get(ns.idFromName("aegis-quotas-v1"));
    const permit = await budget.fetch("https://budget.internal/reserve", {
      method: "POST",
    });
    if (permit.status === 429)
      return {
        ok: false,
        result: { status: "LIMIT_REACHED", diagnostic: "LOCAL_LIMIT" },
      };
    if (permit.status !== 204) return unavailable("BUDGET_ERROR");
  } catch {
    return unavailable("BUDGET_ERROR");
  }
  return {
    ok: true,
    token: env.INTEL_TOKEN,
    accountId: env.INTEL_ACCOUNT_ID,
  };
}

function parseRiskNames(list: unknown[]) {
  return list.map((item) => {
    if (!record(item) || typeof item.name !== "string" || !item.name.trim())
      throw new IntelFailure("INVALID_RISK_LIST");
    return item.name.trim().toLowerCase();
  });
}

function classifyRisks(direct: unknown, inherited: unknown = []) {
  if ((direct != null && !Array.isArray(direct)) || !Array.isArray(inherited))
    throw new IntelFailure("INVALID_RISK_LIST");
  const risks = parseRiskNames(direct ?? []);
  if (risks.includes("phishing")) return "PHISHING" as const;
  if (risks.includes("malware")) return "MALWARE" as const;
  if (risks.length || parseRiskNames(inherited).length)
    return "OTHER_RISK" as const;
  return direct == null
    ? ("NO_CLASSIFICATION" as const)
    : ("NO_MATCH" as const);
}

export async function intelligence(
  host: string,
  env: Env,
  send: Transport,
  eligible: boolean,
) {
  const unavailable = (diagnostic: string) => ({
    status: "UNAVAILABLE",
    diagnostic,
  });
  if (!env.INTEL_TOKEN) return { status: "DISABLED" };
  if (!eligible) return { status: "SKIPPED" };
  const slot = await reserveIntelSlot(env);
  if (!slot.ok) return slot.result;
  try {
    const api = new URL(cf + "accounts/" + slot.accountId + "/intel/domain");
    api.searchParams.set("domain", host);
    api.searchParams.set("skip_dns", "true");
    api.searchParams.set("skip_ranking", "true");
    const data = await request(
      send,
      api.href,
      {
        method: "GET",
        headers: { Authorization: "Bearer " + slot.token },
      },
      env.LOCAL_PROVIDER_TESTING === "true" ? "intel" : false,
    );
    if (!record(data) || data.success !== true)
      return unavailable("API_ERROR" + intelErrorCode(data));
    if (!record(data.result)) return unavailable("NO_RESULT");
    if (hostname(data.result.domain) !== host)
      return unavailable("DOMAIN_MISMATCH");
    // Cloudflare marks both lists optional. Missing direct evidence is
    // different from an explicit empty list, and inherited risks still apply.
    const status = classifyRisks(
      data.result.risk_types,
      data.result.inherited_risk_types ?? [],
    );
    const score = data.result.risk_score;
    const riskScore =
      typeof score === "number" && score >= 0 && score <= 1 ? score : undefined;
    return { status, riskScore };
  } catch (error) {
    return unavailable(
      error instanceof IntelFailure ? error.diagnostic : "LOOKUP_ERROR",
    );
  }
}

function nonEmptyString(raw: unknown): string | null {
  return typeof raw === "string" && raw.trim() ? raw.trim() : null;
}

export async function urlIntelligence(
  targetUrl: string,
  host: string,
  env: Env,
  send: Transport,
) {
  const unavailable = (diagnostic: string) => ({
    status: "UNAVAILABLE",
    diagnostic,
  });
  const slot = await reserveIntelSlot(env);
  if (!slot.ok) return slot.result;
  try {
    const api = new URL(cf + "accounts/" + slot.accountId + "/intel/url");
    api.searchParams.set("url", targetUrl);
    const data = await request(
      send,
      api.href,
      {
        method: "GET",
        headers: { Authorization: "Bearer " + slot.token },
      },
      "intel",
    );
    if (!record(data) || data.success !== true)
      return unavailable("API_ERROR" + intelErrorCode(data));
    if (!record(data.result)) return unavailable("NO_RESULT");
    if (Object.keys(data.result).length === 0)
      return { status: "NO_CLASSIFICATION" };
    const rawHost = nonEmptyString(data.result.hostname);
    const rawFullUrl = data.result.full_url ?? data.result.url;
    if (rawFullUrl != null && rawFullUrl !== "") {
      if (typeof rawFullUrl !== "string") return unavailable("URL_MISMATCH");
      const echoedUrl = new URL(
        /^https?:\/\//i.test(rawFullUrl)
          ? rawFullUrl
          : new URL(targetUrl).protocol + "//" + rawFullUrl,
      );
      if (echoedUrl.hostname !== host) return unavailable("DOMAIN_MISMATCH");
      if (echoedUrl.href !== targetUrl) return unavailable("URL_MISMATCH");
      // When full_url confirms the exact hostname, tolerate Cloudflare rolling up
      // `hostname` to a parent/apex domain (e.g., appspot.com).
      if (rawHost) {
        const echoed = hostname(rawHost);
        if (!echoed || (echoed !== host && !host.endsWith("." + echoed)))
          return unavailable("DOMAIN_MISMATCH");
      }
    } else if (rawHost) {
      if (hostname(rawHost) !== host) return unavailable("DOMAIN_MISMATCH");
    } else if (
      data.result.risk_type == null ||
      (Array.isArray(data.result.risk_type) &&
        data.result.risk_type.length === 0 &&
        rawFullUrl === "" &&
        data.result.hostname === "" &&
        data.result.url_path === "")
    ) {
      // A blank URL record with an empty risk list has no target to verify.
      // It is neither an explicit negative for this URL nor a host mismatch.
      return { status: "NO_CLASSIFICATION" };
    } else {
      return unavailable("DOMAIN_MISMATCH");
    }
    // URL Intelligence uses singular `risk_type`, whereas Domain Intelligence uses `risk_types`.
    const status = classifyRisks(data.result.risk_type);
    const categories = Array.isArray(data.result.content_categories)
      ? data.result.content_categories
          .filter(
            (item) =>
              record(item) && typeof item.name === "string" && item.name.trim(),
          )
          .map((item) => (item.name as string).trim().slice(0, 64))
          .slice(0, 10)
      : [];
    return {
      status,
      ...(categories.length ? { contentCategories: categories } : {}),
    };
  } catch (error) {
    return unavailable(
      error instanceof IntelFailure ? error.diagnostic : "LOOKUP_ERROR",
    );
  }
}
