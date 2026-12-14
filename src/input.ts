import { parse } from "tldts";

export type Input =
  | { domain: string }
  | { bitlyCode: string; userInitiated: true };

export type PublicUrl = {
  url: string;
  host: string;
  http: boolean;
};

export type UrlIntelInput = PublicUrl & {
  userInitiated: true;
  sendFullUrl: true;
};

export function hostname(raw: unknown): string | null {
  if (
    typeof raw !== "string" ||
    raw.length > 253 ||
    !/^[a-z0-9.-]+$/i.test(raw)
  )
    return null;
  const host = raw.toLowerCase();
  if (
    host
      .split(".")
      .some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
  )
    return null;
  try {
    if (new URL("https://" + host).hostname !== host) return null;
  } catch {
    return null;
  }
  const info = parse(host);
  return !info.isIp && info.isIcann && info.domain ? host : null;
}

export function parseInput(data: unknown): Input | null {
  if (!data || typeof data !== "object" || Array.isArray(data)) return null;
  const obj = data as Record<string, unknown>;
  const size = Object.keys(obj).length;
  if (size === 1 && Object.hasOwn(obj, "domain")) {
    const domain = hostname(obj.domain);
    return domain ? { domain } : null;
  }
  if (
    size === 2 &&
    obj.userInitiated === true &&
    typeof obj.bitlyCode === "string" &&
    /^[A-Za-z0-9_-]{1,64}$/.test(obj.bitlyCode)
  ) {
    return { bitlyCode: obj.bitlyCode, userInitiated: true };
  }
  return null;
}

export function parsePublicUrl(raw: unknown): PublicUrl | null {
  if (
    typeof raw !== "string" ||
    !raw ||
    raw.length > 2048 ||
    !/^https?:\/\/[^/?#]+/i.test(raw) ||
    /[\x00-\x20\x7f\\]/.test(raw)
  )
    return null;
  const authority = raw.split("://")[1]?.split(/[/?#]/)[0] ?? "";
  if (authority.includes("@")) return null;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password || parsed.port) return null;
  const host = hostname(parsed.hostname);
  if (!host) return null;
  // Strip fragments locally so client-side anchors or OAuth tokens never leave AEGIS.
  parsed.hash = "";
  return {
    url: parsed.href,
    host,
    http: parsed.protocol === "http:",
  };
}

export function parseUrlIntelInput(data: unknown): UrlIntelInput | null {
  if (!data || typeof data !== "object" || Array.isArray(data)) return null;
  const obj = data as Record<string, unknown>;
  if (
    Object.keys(obj).length !== 3 ||
    obj.userInitiated !== true ||
    obj.sendFullUrl !== true
  )
    return null;
  const parsed = parsePublicUrl(obj.url);
  if (!parsed) return null;
  return {
    ...parsed,
    userInitiated: true,
    sendFullUrl: true,
  };
}

export class BodyTooLarge extends Error {}

// Each canonical Base64 string represents exactly four bytes. A URL may
// generate at most five host suffixes times six path variants.
export function parsePrefixes(data: unknown): string[] | null {
  if (
    !data ||
    typeof data !== "object" ||
    Array.isArray(data) ||
    Object.keys(data).length !== 1 ||
    !("prefixes" in data)
  )
    return null;
  const values = data.prefixes;
  if (
    !Array.isArray(values) ||
    !values.length ||
    values.length > 30 ||
    values.some(
      (v) => typeof v !== "string" || !/^[A-Za-z0-9+/]{5}[AQgw]==$/.test(v),
    ) ||
    new Set(values).size !== values.length
  )
    return null;
  return values;
}
export async function readBytes(source: Request | Response, limit: number) {
  if (Number(source.headers.get("content-length")) > limit)
    throw new BodyTooLarge();
  const reader = source.body?.getReader();
  if (!reader) throw new Error();
  const buffer = new Uint8Array(limit);
  let offset = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    if (offset + value.byteLength > limit) {
      void reader.cancel().catch(() => {});
      throw new BodyTooLarge();
    }
    buffer.set(value, offset);
    offset += value.byteLength;
  }
  return buffer.subarray(0, offset);
}

export async function readJson(
  source: Request | Response,
  limit: number,
): Promise<unknown> {
  return JSON.parse(
    new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
      await readBytes(source, limit),
    ),
  );
}

const shorteners = new Set([
  "bit.ly",
  "bitly.com",
  "tinyurl.com",
  "t.co",
  "ow.ly",
  "is.gd",
  "buff.ly",
  "rb.gy",
  "cutt.ly",
  "rebrand.ly",
  "shorturl.at",
  "goo.gl",
  "lnkd.in",
  "youtu.be",
  "forms.gle",
  "amzn.to",
]);
export function isShortener(host: string): boolean {
  return shorteners.has(parse(host).domain ?? "");
}

// Limited, explainable indicators. IDNs and longer hostnames alone are not proof of phishing.
const brands = [
  "google",
  "paypal",
  "microsoft",
  "apple",
  "amazon",
  "instagram",
  "facebook",
];
export function indicators(host: string): string[] {
  const result: string[] = [];
  const label =
    parse(host, { allowPrivateDomains: true }).domainWithoutSuffix ?? "";
  const folded = label
    .replaceAll("0", "o")
    .replaceAll("1", "l")
    .replaceAll("3", "e")
    .replaceAll("5", "s")
    .replaceAll("-", "");
  if (label !== folded && brands.includes(folded))
    result.push("POSSIBLE_BRAND_IMPERSONATION");
  if (
    /(?:^|[.-])(?:login|verify|kyc|signin|secure|update|reset)(?:[.-]|$)/.test(
      host,
    ) &&
    host.split(/[.-]/).some((token) => brands.includes(token)) &&
    !brands.includes(label)
  ) {
    result.push("BRAND_AND_ACCOUNT_TERMS");
  }
  return result;
}
