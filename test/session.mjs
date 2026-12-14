import { generateKeyPairSync, sign } from "node:crypto";

export function sessionFixture() {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const issuer = "https://test.clerk.accounts.dev";
  const bindings = {
    AUTH_MODE: "clerk",
    CLERK_ISSUER: issuer,
    CLERK_JWT_KEY: publicKey.export({ format: "pem", type: "spki" }),
    CLERK_ADMIN_IDS: "user_Admin",
  };
  const encode = (value) =>
    Buffer.from(JSON.stringify(value)).toString("base64url");
  function token(patch = {}, header = {}) {
    const now = Math.floor(Date.now() / 1000);
    const base =
      encode({ alg: "RS256", typ: "JWT", ...header }) +
      "." +
      encode({
        iss: issuer,
        sub: "user_Admin",
        sid: "sess_Test",
        iat: now,
        exp: now + 60,
        nbf: now - 5,
        ...patch,
      });
    return (
      base +
      "." +
      sign("RSA-SHA256", Buffer.from(base), privateKey).toString("base64url")
    );
  }
  return { bindings, token };
}
