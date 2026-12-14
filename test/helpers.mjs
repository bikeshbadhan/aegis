import { createWorker } from "../src/index.ts";
import { createHash, randomBytes } from "node:crypto";
export const digest = (name) =>
  createHash("sha256")
    .update(name + "/")
    .digest("base64");
export const clear = () => Response.json({ cacheDuration: "300s" });
export const flagged = (host, attrs = [], fullHash = digest(host)) =>
  Response.json({
    fullHashes: [
      {
        fullHash,
        fullHashDetails: [
          { threatType: "SOCIAL_ENGINEERING", attributes: attrs },
        ],
      },
    ],
    cacheDuration: "300s",
  });

export function setup(handler = clear, overrides = {}) {
  const calls = [],
    work = [];
  const token = randomBytes(32).toString("hex");
  const env = {
    AEGIS_TOKEN: token,
    GOOGLE_API_KEY: "mock-key",
    BITLY_TOKEN: "fake",
    LIMITER: { limit: async () => ({ success: true }) },
    ...overrides,
  };
  const worker = createWorker(async (url, init) => {
    calls.push({ url, init });
    return handler(url, init);
  });
  async function run(input, opts = {}) {
    const { path = "/v1/check", method = "POST", headers = {}, raw } = opts;
    const req = new Request("https://worker.example" + path, {
      method,
      headers: {
        "content-type": "application/json",
        authorization: "Bearer " + token,
        ...headers,
      },
      body: method === "GET" ? undefined : (raw ?? JSON.stringify(input)),
    });
    const res = await worker.fetch(req, env, {
      waitUntil: (promise) => work.push(promise),
    });
    await Promise.all(work);
    return { status: res.status, headers: res.headers, data: await res.json() };
  }
  return { run, calls };
}
