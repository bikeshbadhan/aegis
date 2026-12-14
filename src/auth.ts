import type { Env } from "./providers.ts";

// Clerk signs session JWTs using RS256. Pin the key to this deployment.
// Never select the key or algorithm from a request.
const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
let cached: { pem: string; key: CryptoKey } | undefined;
async function publicKey(pem: string) {
  if (cached?.pem === pem) return cached.key;
  const match =
    /^-----BEGIN PUBLIC KEY-----([a-zA-Z0-9+/=\s]+)-----END PUBLIC KEY-----$/.exec(
      pem.replaceAll("\\n", "\n").trim(),
    );
  if (!match?.[1]) throw Error("Invalid Clerk public key");
  const der = Uint8Array.from(atob(match[1].replace(/\s/g, "")), (c) =>
    c.charCodeAt(0),
  );
  const key = await crypto.subtle.importKey("spki", der, algorithm, false, [
    "verify",
  ]);
  cached = { pem, key };
  return key;
}

function bytes(segment: string) {
  return Uint8Array.from(
    atob(segment.replaceAll("-", "+").replaceAll("_", "/")),
    (c) => c.charCodeAt(0),
  );
}
function decode(segment: string): Record<string, unknown> {
  const value: unknown = JSON.parse(
    new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
      bytes(segment),
    ),
  );
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw Error();
  return value as Record<string, unknown>;
}

export async function clerkUser(header: string | null, env: Env) {
  if (!env.CLERK_JWT_KEY || !env.CLERK_ISSUER)
    throw Error("Missing Clerk configuration");
  const key = await publicKey(env.CLERK_JWT_KEY);
  if (!header || header.length > 8192) return null;
  const token =
    /^Bearer ([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/i.exec(
      header,
    );
  if (!token) return null;
  try {
    const meta = decode(token[1]!);
    if (
      meta.alg !== "RS256" ||
      meta.typ !== "JWT" ||
      meta.crit !== undefined ||
      meta.b64 !== undefined
    )
      return null;
    const signed = new TextEncoder().encode(token[1] + "." + token[2]);
    if (!(await crypto.subtle.verify(algorithm, key, bytes(token[3]!), signed)))
      return null;
    const claims = decode(token[2]!);
    const now = Date.now() / 1000;
    // Native clients can omit azp. Explicit origins must be trusted.
    if (
      claims.iss !== env.CLERK_ISSUER ||
      (claims.azp !== undefined &&
        claims.azp !== env.CLERK_ISSUER &&
        claims.azp !== env.CLERK_AUTHORIZED_PARTY) ||
      (claims.sts !== undefined && claims.sts !== "active") ||
      typeof claims.sub !== "string" ||
      !/^user_[a-zA-Z0-9]+$/.test(claims.sub) ||
      typeof claims.sid !== "string" ||
      !/^sess_[a-zA-Z0-9]+$/.test(claims.sid) ||
      typeof claims.exp !== "number" ||
      !Number.isSafeInteger(claims.exp) ||
      claims.exp <= now ||
      typeof claims.nbf !== "number" ||
      !Number.isSafeInteger(claims.nbf) ||
      claims.nbf > now ||
      typeof claims.iat !== "number" ||
      !Number.isSafeInteger(claims.iat) ||
      claims.iat > now + 5 ||
      claims.iat >= claims.exp
    )
      return null;
    return claims.sub;
  } catch {
    return null;
  }
}
