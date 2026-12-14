import { parse } from "tldts";
import { hostname, isShortener, readJson } from "./input.ts";
import { record } from "./providers.ts";
import type { Env, Transport } from "./providers.ts";

const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i;
const fail = (status: number, error: string) => ({
  status,
  body: { error, action: "HOLD" },
});
const pending = (ticket: string) => ({
  status: 202,
  body: { ticket, status: "PENDING", visibility: "PUBLIC", action: "HOLD" },
});
const text = new TextEncoder();
async function sign(
  id: string,
  expiry: string,
  domain: string,
  secret: string,
) {
  const key = await crypto.subtle.importKey(
    "raw",
    text.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = await crypto.subtle.sign(
    "HMAC",
    key,
    text.encode(JSON.stringify(["scan-v1", id, expiry, domain])),
  );
  return [...new Uint8Array(mac)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// No URL from a client is forwarded. Require explicit public disclosure and only
// construct an HTTPS root for the exact registrable domain shown in the prompt.
export async function scan(
  input: unknown,
  poll: boolean,
  env: Env,
  send: Transport,
) {
  const bad = () => fail(400, "INVALID_PUBLIC_SCAN");
  if (!record(input) || Object.keys(input).length !== (poll ? 2 : 3))
    return bad();
  const domain = hostname(input.domain);
  if (
    !domain ||
    parse(domain, { allowPrivateDomains: true }).domain !== domain ||
    parse(domain, { allowPrivateDomains: true }).isPrivate ||
    isShortener(domain)
  )
    return bad();
  if (!poll && (input.userInitiated !== true || input.publishPublicly !== true))
    return bad();
  const token = env.SCANNER_TOKEN;
  const account = env.SCANNER_ACCOUNT_ID;
  const ns = env.PROVIDER_BUDGET;
  if (!token || !account || !/^[a-f0-9]{32}$/i.test(account) || !ns)
    return fail(503, "SCANNER_NOT_CONFIGURED");
  let id = "";
  let ticket = "";
  if (poll) {
    if (typeof input.ticket !== "string") return bad();
    ticket = input.ticket;
    const [scanId, expiry, signature, ...extra] = ticket.split(".");
    if (
      extra.length ||
      !scanId ||
      !uuid.test(scanId) ||
      !expiry ||
      !/^\d{13}$/.test(expiry) ||
      Number(expiry) <= Date.now() ||
      signature !== (await sign(scanId, expiry, domain, token))
    )
      return bad();
    id = scanId;
  }
  const budget = ns.get(ns.idFromName("aegis-quotas-v1"));
  const permit = await budget.fetch(
    "https://budget.internal/" + (poll ? "poll" : "submit"),
    { method: "POST" },
  );
  if (permit.status !== 204)
    return fail(permit.status === 429 ? 429 : 503, "SCAN_BUDGET_UNAVAILABLE");
  const base =
    "https://api.cloudflare.com/client/v4/accounts/" +
    account +
    "/urlscanner/v2/";
  const root = "https://" + domain + "/";
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const response = await send(base + (poll ? "result/" + id : "scan"), {
      method: poll ? "GET" : "POST",
      redirect: "manual",
      cache: "no-store",
      signal: controller.signal,
      headers: {
        Authorization: "Bearer " + token,
        "Content-Type": "application/json",
      },
      ...(poll
        ? {}
        : { body: JSON.stringify({ url: root, visibility: "Public" }) }),
    });
    if (response.status === 429) return fail(429, "SCANNER_RATE_LIMITED");
    if (poll && [404, 202].includes(response.status)) return pending(ticket);
    if (!response.ok) throw Error();
    const data = await readJson(response, poll ? 4194304 : 16384);
    if (!record(data)) throw Error();
    if (!poll) {
      if (typeof data.uuid !== "string" || !uuid.test(data.uuid)) throw Error();
      const expiry = String(Date.now() + 600000);
      return pending(
        [data.uuid, expiry, await sign(data.uuid, expiry, domain, token)].join(
          ".",
        ),
      );
    }
    if (
      !record(data.task) ||
      data.task.uuid !== id ||
      data.task.url !== root ||
      !record(data.verdicts) ||
      !record(data.verdicts.overall) ||
      typeof data.verdicts.overall.malicious !== "boolean"
    )
      throw Error();
    const malicious = data.verdicts.overall.malicious;
    return {
      status: 200,
      body: {
        status: "COMPLETE",
        scope: "PUBLIC_ROOT_ONLY",
        domain,
        visibility: "PUBLIC",
        signal: malicious ? "MALICIOUS" : "NO_MATCH",
        action: malicious ? "BLOCK" : "CONTINUE_CHECKS",
      },
    };
  } catch {
    return fail(502, "SCAN_UNVERIFIED");
  } finally {
    clearTimeout(timer);
  }
}
