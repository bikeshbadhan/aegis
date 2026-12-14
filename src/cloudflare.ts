import { parse } from "tldts";
import { hostname } from "./input.ts";
import { request, record, IntelFailure, intelErrorCode } from "./providers.ts";
import type { Env, Transport } from "./providers.ts";

const cf = "https://api.cloudflare.com/client/v4/";
const radarKey = "radar:popular:v2";
const maxAge = 48 * 3600 * 1000;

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
}

function label(host: string) {
  return parse(host, { allowPrivateDomains: true }).domainWithoutSuffix ?? "";
}
export async function radar(host: string, env: Env) {
  if (!env.RADAR_TOKEN || !env.REPUTATION) return "DISABLED";
  try {
    const data: unknown = await env.REPUTATION.get(radarKey, "json");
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

// One global SQLite-backed Durable Object serializes monthly reservations.
// It receives no submitted domains, client identity, or provider credentials in requests.
export class ProviderBudget {
  scanCap: number;
  state: DurableObjectState;
  cap: number;
  constructor(state: DurableObjectState, env: Env) {
    this.state = state;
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
    if (
      req.method !== "POST" ||
      !["/reserve", "/submit", "/poll"].includes(path)
    )
      return new Response(null, { status: 400 });
    const scan = path !== "/reserve";
    const key = scan ? "public" : "intel";
    const month = new Date().toISOString().slice(0, 7);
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
      return { status: "LIMIT_REACHED", diagnostic: "LOCAL_LIMIT" };
    if (permit.status !== 204) return unavailable("BUDGET_ERROR");
  } catch {
    return unavailable("BUDGET_ERROR");
  }
  try {
    const api = new URL(
      cf + "accounts/" + env.INTEL_ACCOUNT_ID + "/intel/domain",
    );
    api.searchParams.set("domain", host);
    api.searchParams.set("skip_dns", "true");
    api.searchParams.set("skip_ranking", "true");
    const data = await request(
      send,
      api.href,
      {
        method: "GET",
        headers: { Authorization: "Bearer " + env.INTEL_TOKEN },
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
    const direct = data.result.risk_types;
    const inherited = data.result.inherited_risk_types ?? [];
    if ((direct != null && !Array.isArray(direct)) || !Array.isArray(inherited))
      return unavailable("INVALID_RISK_LIST");
    const names = (list: unknown[]) =>
      list.map((item) => {
        if (!record(item) || typeof item.name !== "string" || !item.name.trim())
          throw new IntelFailure("INVALID_RISK_LIST");
        return item.name.trim().toLowerCase();
      });
    const score = data.result.risk_score;
    const riskScore =
      typeof score === "number" && score >= 0 && score <= 1 ? score : undefined;
    const risks = names(direct ?? []);
    if (risks.includes("phishing")) return { status: "PHISHING", riskScore };
    if (risks.includes("malware")) return { status: "MALWARE", riskScore };
    if (risks.length || names(inherited).length)
      return { status: "OTHER_RISK", riskScore };
    return {
      status: direct == null ? "NO_CLASSIFICATION" : "NO_MATCH",
      riskScore,
    };
  } catch (error) {
    return unavailable(
      error instanceof IntelFailure ? error.diagnostic : "LOOKUP_ERROR",
    );
  }
}
