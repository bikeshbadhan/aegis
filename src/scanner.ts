import { parse } from "tldts";
import { hostname, isShortener, parsePublicUrl, readJson } from "./input.ts";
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
  target: string,
  secret: string,
  tag: "scan-v1" | "scan-url-v1" = "scan-v1",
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
    text.encode(JSON.stringify([tag, id, expiry, target])),
  );
  return [...new Uint8Array(mac)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// Require explicit public disclosure. Supports registrable domain roots by default
// and explicit opt-in full-URL scans when `scanFullUrl: true` is supplied.
export async function scan(
  input: unknown,
  poll: boolean,
  env: Env,
  send: Transport,
) {
  const bad = () => fail(400, "INVALID_PUBLIC_SCAN");
  if (!record(input)) return bad();
  const keys = Object.keys(input);
  const isUrlMode = "url" in input;
  let domain = "";
  let targetUrl = "";
  let signTarget = "";
  let signTag: "scan-v1" | "scan-url-v1" = "scan-v1";
  if (isUrlMode) {
    if (keys.length !== (poll ? 2 : 4)) return bad();
    const parsed = parsePublicUrl(input.url);
    if (!parsed || isShortener(parsed.host)) return bad();
    if (
      !poll &&
      (input.userInitiated !== true ||
        input.publishPublicly !== true ||
        input.scanFullUrl !== true)
    )
      return bad();
    domain = parsed.host;
    targetUrl = parsed.url;
    signTarget = parsed.url;
    signTag = "scan-url-v1";
  } else {
    if (keys.length !== (poll ? 2 : 3)) return bad();
    const checked = hostname(input.domain);
    if (
      !checked ||
      parse(checked, { allowPrivateDomains: true }).domain !== checked ||
      parse(checked, { allowPrivateDomains: true }).isPrivate ||
      isShortener(checked)
    )
      return bad();
    if (
      !poll &&
      (input.userInitiated !== true || input.publishPublicly !== true)
    )
      return bad();
    domain = checked;
    targetUrl = "https://" + checked + "/";
    signTarget = checked;
  }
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
      signature !== (await sign(scanId, expiry, signTarget, token, signTag))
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
        : { body: JSON.stringify({ url: targetUrl, visibility: "Public" }) }),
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
        [
          data.uuid,
          expiry,
          await sign(data.uuid, expiry, signTarget, token, signTag),
        ].join("."),
      );
    }
    if (
      !record(data.task) ||
      data.task.uuid !== id ||
      data.task.url !== targetUrl
    )
      throw Error();
    if (
      typeof data.task.status === "string" &&
      ["Queued", "InProgress", "InPostProcessing"].includes(data.task.status)
    )
      return pending(ticket);
    if (typeof data.task.success !== "boolean") throw Error();
    if (!data.task.success) return fail(502, "SCAN_FAILED");
    if (
      !record(data.verdicts) ||
      !record(data.verdicts.overall) ||
      typeof data.verdicts.overall.hasVerdicts !== "boolean" ||
      typeof data.verdicts.overall.malicious !== "boolean"
    )
      throw Error();
    if (!data.verdicts.overall.hasVerdicts)
      return fail(502, "SCAN_INCONCLUSIVE");
    const malicious = data.verdicts.overall.malicious;
    return {
      status: 200,
      body: {
        status: "COMPLETE",
        scope: isUrlMode ? "PUBLIC_URL" : "PUBLIC_ROOT_ONLY",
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
